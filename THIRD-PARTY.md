# Third-Party Components

This document records third-party components, their licenses, and how FreeHold uses or distributes them. [COPYRIGHT.md](COPYRIGHT.md) covers content authored by this project. The upstream license texts govern each component; this record summarizes their application here.

The [2026-11-08 dependency review](docs/implementation/evidence/dependency-refresh-20261108.json.archive.gz)
and the [2026-11-27 Rocq/opam refresh](docs/implementation/evidence/rocq-dependency-refresh-20261127.json)
record licenses for reviewed packages and crates, sources retained unchanged,
and the versions their constraints permit. Q45 tracks qualification of the
Rocq/opam refresh. [Q45 qualification](tools/opam/README.md#rocq-dependency-refresh)

## How to read this page

Components are grouped by their relationship to this repository:

- **Vendored:** source code is tracked and redistributed here, with its license and notices.
- **Fetched:** build declarations track a URL and integrity hash; the upstream supplies the source at configure time.
- **Submodule:** a gitlink records an upstream URL and commit. Source is obtained separately when the submodule is initialized.
- **Used, not conveyed:** a locally installed library or tool supports the build but is not distributed here.
- **Read ahead of a milestone:** a candidate is reviewed before incorporation. Any existing pin is identified separately.

**No tracked file is governed by reciprocal or non-commercial terms.** Such terms do apply to some external tools, libraries, potential build outputs, and candidates described below. Distribution obligations and restrictions on use are assessed separately.

Review the upstream's own licensing statements, including license files, source headers, manifests, packaging metadata, and README notices. A missing license file or an inconclusive hosting-service classification does not establish that no terms are stated. Record any missing redistribution notice separately from the stated grant.

Contents: [Vendored](#vendored-and-redistributed-here) · [Fetched](#fetched-at-build-time) · [Submodules](#pinned-as-submodules) · [Build dependencies](#used-by-the-build-not-conveyed) · [Milestone reviews](#read-ahead-of-a-later-milestone).

## Vendored, and redistributed here

Each component retains its upstream license file unmodified. ArenaPlan shares the root license text.

| Component | Version or pin | Upstream | License | License text |
| --- | --- | --- | --- | --- |
| [ArenaPlan Rocq models](tools/README.md#updating-arenaplan) | [Git commit and file hashes](tools/memory-planner/arenaplan.json) | [symbiogenesis/ArenaPlan](https://github.com/symbiogenesis/ArenaPlan) | `Apache-2.0` | [LICENSE.md](LICENSE.md) |
| [CycloneDX 1.5 and referenced JSON schemas](tools/cyclonedx/) | [`52dc6af1`](https://github.com/CycloneDX/specification/tree/52dc6af1178c975df9b4e880ed34fee682daa7de/schema) | OWASP Foundation | `Apache-2.0` | [LICENSE.md](tools/cyclonedx/LICENSE.md) |
| Curated Sail model, `model/` | `8f91355e` | `riscv/sail-riscv` | `BSD-2-Clause` | [model/LICENCE](model/LICENCE) |
| Transplanted capability semantics | n/a | `CTSRD-CHERI/sail-cheri-riscv` | `BSD-2-Clause` | [model/LICENCE.cheri](model/LICENCE.cheri) |
| Transcribed capability-helper properties, `model/model/unit_tests/cap_properties.sail` | `4da8fd10` | `CTSRD-CHERI/sail-cheri-riscv-verif` | `BSD-2-Clause` | [model/LICENCE.cheri-verif](model/LICENCE.cheri-verif) |
| ELFIO | `660e9051`, on `main`; the header reports 3.14 | Serge Lamikhov-Center | `MIT` | `model/dependencies/elfio/LICENSE.txt` |
| Berkeley SoftFloat | `c7108fe3`, on `master`, with one locally changed file | The Regents of the University of California, John R. Hauser | `BSD-3-Clause` | `model/dependencies/softfloat/berkeley-softfloat-3/COPYING.txt` |

FreeHold redistributes ArenaPlan's [contract](proofs/MemoryPlannerContracts.v),
[resource](proofs/MemoryPlannerResources.v) and [encoding](proofs/MemoryPlannerCertificates.v)
models from the separate Rocq revision in the [pin](tools/memory-planner/arenaplan.json).
The [import check](tools/README.md#updating-arenaplan) removes FreeHold's
generated requirement manifests before verifying those bytes. The donor license and
[NOTICE](tools/memory-planner/NOTICE.md) were reviewed with the source.
The notice retains the upstream bytes under a Markdown filename. The planner
package is [fetched separately](#optional-static-memory-research-tools).

The [release tool](tools/vos/cli/release.py#_validate_sbom) verifies the exact
upstream schema bytes before offline validation. FreeHold redistributes the BOM,
SPDX identifier and JSON Signature Format schemas unchanged as host inputs.
The selected [license](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/LICENSE)
and [copyright statement](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/README.md#copyright--license)
credit the OWASP Foundation. The JSF schema retains its attribution to Anders
Rundgren. The upstream license file retains its bytes under a Markdown filename.

These licenses are permissive. Redistribution must retain the applicable notices, conditions, and disclaimers; BSD-3-Clause also restricts endorsement using the holders' or contributors' names. None requires source disclosure or restricts a field of use.

The curated model is a modified derivative: curation removes upstream features and incorporates capability semantics. Its upstream notices remain applicable, and project modifications use the same terms, as recorded in [COPYRIGHT.md](COPYRIGHT.md).

The indexed segmented-store overlap helper is adapted from
[sail-riscv PR 1990](https://github.com/riscv/sail-riscv/pull/1990), at the exact
source revision identified by the [merged-upstream review](docs/implementation/upstream-merged-review.md#model-and-hardware).
That revision's own `LICENCE`, read on 2026-10-22, is byte-identical to
`model/LICENCE`, SHA-256
`14cfdf5bfb57ba19f57f31c4a79b3712ede0fda06b1674cb40dec393f8694185`.
The helper retains the model's BSD-2-Clause notices; the authored local regression
uses the same model-tree terms. This incorporation does not change the separate
comparison gitlink or the curated tree's recorded starting revision.

The curated model also distributes the `vfwmaccbf16.vf` register-group check
ordering from [sail-riscv PR 2115](https://github.com/riscv/sail-riscv/pull/2115)
and an independently written [Sail regression](model/model/unit_tests/test_vector_bf16.sail)
under BSD-2-Clause. The [merge revision's license](https://github.com/riscv/sail-riscv/blob/6e2f7a935b82df6cc5c8eedafa947b8b3cd8d51c/LICENCE),
read on 2026-12-14, matches [model/LICENCE](model/LICENCE) byte for byte.
The [adoption contract](docs/implementation/upstream-adoption.md#bf16-widening-legality)
keeps the integer-register scalar operand and excludes the upstream change
for accrued floating-point flags.

[model/LICENCE](model/LICENCE) governs the curated tree under BSD-2-Clause and excludes third-party code in `dependencies/`, where ELFIO and SoftFloat retain their own licenses. The capability-helper properties are transcribed for Sail 0.20.2 and the frozen capability widths because the upstream file does not load unchanged; the transcription loads unchanged at the locked 0.20.3. Their separate notice preserves the upstream holders and funding acknowledgements. K-80 checks the tracked license paths in the table.

ELFIO has no release after `Release_3.12`. The vendored headers and README are the untagged `main` commit `660e90514a2e80fba1c55f2cee07bbeda3d1c601`, which includes bounds, overflow and use-after-free fixes, absent from that release, on the non-lazy load path the emulator's loader uses. Its `LICENSE.txt`, SHA-256 `54e2f5ccbae52ada660f9a38658cac957506b3fb94871fc0f056e9916c34aa2f` and read at that commit on 2026-09-29, states MIT, as does the notice each header except `elfio_version.hpp` carries. The local `CMakeLists.txt` is `Release_3.12`'s with a `SYSTEM` include and `SKIP_LINTING` added; it omits the upstream `ario` target and upstream's later top-level-only packaging changes.

SoftFloat is [Berkeley SoftFloat Release 3e development source](https://github.com/ucb-bar/berkeley-softfloat-3/tree/c7108fe3ed4138751b141840b1cc359af0f1d445)
at `c7108fe3ed4138751b141840b1cc359af0f1d445`. The
[license](https://github.com/ucb-bar/berkeley-softfloat-3/blob/c7108fe3ed4138751b141840b1cc359af0f1d445/COPYING.txt)
was read on 2026-12-24 and matches the retained BSD-3-Clause notice, SHA-256
`145ea96b4a4a04a1a7738d2a2bf9e830f861971e69606187b018d9e8fc0b95c7`.
Upstream has the corrected BF16 NaN predicate and the x86_64 `static inline`
definition. The vendored tree preserves the local x86_64 header's end-of-file
format and omits the upstream CI configuration. The updated 8086-SSE conversions
shift BF16 NaN payloads by 57 bits. The emulator builds the RISC-V specialization. The curated model's instruction set and SoftFloat call sites retain
their existing scope. The source is distributed with the model.

## Fetched at build time

The [CheriAsm loader](tools/README.md#updating-cheriasm) retrieves and checks
the assembler and ELF tools for local use. FreeHold tracks only the pin.
Its upstream notice reads

> CheriAsm\
> Copyright 2026 Edward Miller\
> Adapted from FreeHold and HoldFast.

For the model dependencies, the repository retains each component's license and `CMakeLists.txt` under
`model/dependencies/`. These declarations own the upstream URLs and verified
archive hashes. [Model preparation](tools/README.md#model-build-inputs) acquires and
verifies those archives before configuration, supplies verified local source
directories to `FetchContent`, and disables configuration-time fetching. Direct
CMake users retain the declared download route unless they select offline mode.
Fetched source is not tracked here. Asio's archive-internal directory aliases are
materialized as ordinary copies of their authenticated target contents; the
prepared tree contains no symbolic links.

| Component | Version | Upstream | Integrity hash | License | License text |
| --- | --- | --- | --- | --- | --- |
| [CheriAsm](tools/README.md#updating-cheriasm) | [Git commit](tools/cheriasm-pin.json) | [symbiogenesis/CheriAsm](https://github.com/symbiogenesis/CheriAsm) | [File hashes](tools/cheriasm-pin.json) | `Apache-2.0` | [LICENSE.md](LICENSE.md) |
| CLI11 | 2.7.2 development source | University of Cincinnati, Henry Schreiner | `SHA256` | `BSD-3-Clause` | `model/dependencies/CLI11/LICENSE` |
| Asio | 1.40.0 | Christopher M. Kohlhoff | `SHA3_256` | `BSL-1.0` | `model/dependencies/asio/LICENSE_1_0.txt` |
| jsoncons | 1.10.0 | Daniel Parker | `SHA3_256` | `BSL-1.0` | `model/dependencies/jsoncons/LICENSE` |

CLI11 uses the immutable source at
[`21141b5ec4c3b57555b84dbd7cd982f6053f5d45`](https://github.com/CLIUtils/CLI11/tree/21141b5ec4c3b57555b84dbd7cd982f6053f5d45),
carrying [PR 1472's unsigned conversion refusal](https://github.com/CLIUtils/CLI11/pull/1472)
after release 2.7.2. Its own `LICENSE`, read on 2026-12-31, is byte-identical to
the retained BSD-3-Clause text, SHA-256
`cfc76368aef8f51868fa1cda6bcfa26e583406a4cf8e48e725e7624df24d8855`.
The [emulator parser test](model/test/unit_tests/cli_unsigned_parser.cmake)
confirmed that this revision rejects negative binary and octal payloads and
accepts zero, positive values and the unsigned maximum.
The source archive is fetched with the SHA-256 owned by
[its build declaration](model/dependencies/CLI11/CMakeLists.txt); no upstream
implementation is tracked here. The emulator uses the upstream multi-header
interface. The [bounded adoption contract](docs/implementation/upstream-adoption.md)
owns parser qualification and the fresh hosted model-build requirement.

Hashes identify the downloaded bytes; the licenses govern their use. Dependency updates maintain these pins locally and verify them through a fresh model build. Upstream reconciliation preserves a newer local dependency pin. Asio uses its official GitHub tag archive. The
[Asio 1.40.0 license](https://github.com/chriskohlhoff/asio/blob/b06b5eaf695e255bf3e3807a5596118615c76da6/LICENSE_1_0.txt)
was read from the selected archive on 2026-12-24. It is byte-identical to the
retained BSL-1.0 notice, SHA-256 `c9bff75738922193e67fa726fa225535870d2aa1059f91452c411736284ad566`.

For direct online CMake configuration, [model/test/CMakeLists.txt](model/test/CMakeLists.txt) declares the downloadable test release and the SHA-256 the release publishes for each tarball it can download. Configure refuses an enabled suite with no recorded digest and fails a download whose bytes differ. After extracting a verified tarball it writes `<suite>.manifest` beside the suite, listing the tarball's digest and each extracted file's SHA-256 and path. Every later configure re-hashes the suite and keeps it only when that listing equals the manifest; a suite with no manifest, one that disagrees, or one holding a symbolic link or a name with `;` or `\` is deleted and downloaded again. Configure does not tell a FIFO or device node from a file, and reading one can stall it; the verified `riscv-tests` tarball contains neither, and the sweep and `trace-diff` named next refuse a suite holding one. [tools/vos/cli/model.py](tools/vos/cli/model.py) seeds a new build lane only with a copy that verifies against its manifest, and the profile-refusal sweep and `trace-diff --corpus` read only the declared release's suite, and only when it verifies. The manifest is a record configure keeps in the build tree, not a signature: it detects a suite no verifying configure extracted or one changed since, not a coordinated edit of the suite and its manifest. The `sail-riscv-tests` wrapper is Apache-2.0 and the `riscv-tests` sources are BSD-3-Clause; their license instruments are unchanged in the recorded release. No test binary is tracked or distributed here. The
[2026-12-16 release](https://github.com/riscv-software-src/sail-riscv-tests/releases/tag/2026-12-16)
publishes the asset digests. Its
[wrapper license](https://github.com/riscv-software-src/sail-riscv-tests/blob/2026-12-16/LICENSE)
was read at release commit `12700f579f1f8480276b131c2e5b231eea2a92eb`, together
with the [test source license](https://github.com/riscv-software-src/riscv-tests/blob/5cb0e0fb635eb5d5507850b5b7b9aaf807bc9040/LICENSE).
The release includes three relative links to `src/env/p/link.ld`. Both preparation
routes replace them with ordinary copies before recording the manifest.
The source and binary packages stay external.

jsoncons 1.10.0's selected archive was read on 2026-10-06. Its `LICENSE` is
byte-identical to the retained BSL-1.0 text. The verified SHA3-256 archive pin
includes parser refusal fixes and JSON Schema type checks. Acceptance of the model's
JSON and schema consumers requires the fresh hosted model build.

### Post-quantum validation inputs

The authored [ML-KEM](proofs/campaigns/mlkem_vectors.py) and [ML-DSA](proofs/campaigns/mldsa_vectors.py) campaigns fetch official NIST ACVP inputs at revision `975de31eb83d87039ec88934fdc47d8c312b892d` through [the pin owner](tools/vos/acvp.py), which holds that revision and each file's SHA-256 and refuses cached or downloaded bytes that differ. The campaigns retain the complete notice described under [validation vectors](#validation-vectors-and-quoted-literals). The selected source's own README grants use, copying and distribution with notice and attribution. Only campaign code and the notice are tracked; no NIST implementation is incorporated.

The [boot-signature C campaign](firmware/crypto/README.md) uses the same ACVP
revision's SLH-DSA-FIPS205 and ML-DSA-FIPS204 verification inputs. Its selected
README grants use, copying and distribution with notice and attribution. The driver fetches each file
through the same pin owner, retains the complete notice and acknowledges NIST.
Test data remain unmodified native build inputs. The C verifiers are authored
separately from the FIPS algorithms and local Gallina reference; no upstream
implementation is copied. The independent comparison also uses the installed
OpenSSL oracle below. The tracked offline positive fixtures contain public keys
and signatures generated for authored messages with that oracle, with their
recipe and producer identities; they contain neither private keys nor downloaded
ACVP data.

The campaigns retain ACVP-Server v1.1.0.43.
[Release v1.1.0.44](https://github.com/usnistgov/ACVP-Server/releases/tag/v1.1.0.44)
changes the README and every pinned vector file. Its supported test groups
have the same sizes, but the first accepted test for each boot interface
has different input bytes. The retained receipts cover the earlier data.
Changing the selection requires fresh [reference and oracle comparisons](tools/ci/README.md#openssl-oracle-refresh)
and a [boot target run](firmware/crypto/README.md#hosted-target-campaign)
with matching vector identities.

The independent oracle selects OpenSSL 3.5.9 on the 3.5 LTS line, tag-resolved commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`, from the official archive with SHA-256 `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a`. Its own `LICENSE.txt`, read on 2026-10-19, offers Apache-2.0 and has SHA-256 `7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a`. The archive's separate `external/perl/Text-Template-1.56/LICENSE`, SHA-256 `9837f05336ef3cbacb6a96e1672a0426d81ad01191f214b8d48e22ca62338181`, offers the build-time template machinery under the same terms as Perl 5, Artistic-1.0 OR GPL-1.0-or-later. The private source build retains its manifest; consumers bind the actual executable, loaded libraries and configuration. The [hosted refresh route](tools/ci/README.md#openssl-oracle-refresh) owns the full functional acceptance. The [native build and focused-control bundle](docs/implementation/retained-evidence/dependencies-20261019/native-toolchains/manifest.json), SHA-256 `123319f4a3241d7c916fa6f9e6374bd0743844055de530ae3dfeea69dd10a8eb`, records the actual source build and 28 API/signing controls; it does not replace the full hosted campaigns. Historical Ubuntu 3.5.5 receipts retain their measured package and binary identities. No OpenSSL implementation, source archive or binary is copied or distributed here; these functional comparisons admit no new proof foundation.

The hosted oracle workflow can select [OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10)
for qualification. The official archive at commit
`938b2b47eb2a7c2d12fd0f23aa14b560249883ca` has SHA-256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
Its Apache-2.0 notice and the bundled Perl template license both match the
reviewed 3.5.9 archive. Ordinary oracle consumers select 3.5.9 pending the
complete hosted comparison. [Oracle qualification](tools/ci/README.md#openssl-oracle-refresh)

### Worktree management

FreeHold [loads GitFanout](tools/README.md#updating-gitfanout) for worktree
provisioning, local integration and retirement. The [Git commit and module
hashes](tools/gitfanout-pin.json) identify the external source. FreeHold
redistributes no GitFanout code. The reviewed
[license](https://github.com/symbiogenesis/GitFanout/blob/342f233928f83f38f8506756dc73a68ff6a1a281/LICENSE)
is Apache-2.0. The
[notice](https://github.com/symbiogenesis/GitFanout/blob/342f233928f83f38f8506756dc73a68ff6a1a281/NOTICE)
credits Edward Miller, copyright 2026, and records adaptation from FreeHold
and HoldFast.

### Optional static-memory research tools

The [ArenaPlan pin](tools/memory-planner/arenaplan.json) selects the
HoldFast sources, models, generated C kernels, runtime, public header and
CPython binding. The [loader](tools/README.md#updating-arenaplan) verifies
these inputs before building the host extension. The [notice](tools/memory-planner/NOTICE.md)
credits the HoldFast runtime. FreeHold ships no planner in the target image.

FreeHold adapts the [checked planner](tools/vos/planner/) and
[guest interfaces](tools/memory-planner/native/) from
[ArenaPlan's former Python and adapter sources](https://github.com/symbiogenesis/ArenaPlan/tree/3b2cd348eecc57a3aabbf3930667a3423e70846b/arenaplan),
copyright 2026 Edward Miller, under [Apache 2.0](LICENSE.md).
These files originate in FreeHold and retain their [attribution](tools/memory-planner/PLANNER-NOTICE.md).
FreeHold now maintains the constraint checks, candidate selection, protocol
extraction and evidence replay here. Builds require only the current native
revision. The Rocq models have their own donor record in the pin.

The [candidate integration](docs/implementation/static-memory/candidates.md)
fetches idealloc's `coreba` implementation at the revision and source hashes in
[its manifest](tools/memory-planner/idealloc.json). The [selected fork](https://github.com/pxanthopoulos/idealloc/tree/ded85a7555f893c7e5f277d8b0911d5d6a7e3165)
supplies the seeded algorithm. Its [MIT license](https://github.com/pxanthopoulos/idealloc/blob/ded85a7555f893c7e5f277d8b0911d5d6a7e3165/LICENSE)
was reviewed and matches the pinned hash. It stays with the fetched source. FreeHold supplies the
[Rust bridge](tools/memory-planner/native/idealloc/bridge.rs).
The Apache-2.0 bridge invokes the selected worker pool.
The Rust toolchain is installed from the same
hash-pinned 1.101.0 component archives as the optional Isla tools, whose license
reading is recorded under [Sail agent assistance references](#sail-agent-assistance-references).
Rust tooling, Cargo dependencies, caches, source and executables stay in the
native guest lane; their individual licenses and pinned dependency closure
remain applicable. This is an untrusted candidate producer, not code installed
in a FreeHold image.

The 2026-12-31 review checked the changed idealloc archives against the
[Cargo lock](tools/memory-planner/idealloc.Cargo.lock) and read their license
files. `dlib`, `libredox` and `yeslogic-fontconfig-sys` use MIT. `walkdir`
offers MIT or the Unlicense and `ryu` offers Apache-2.0 or BSL-1.0. The other
updates offer MIT or Apache-2.0. The locked aarch64 Linux release build passed
the [fixed bridge checks](docs/implementation/static-memory/candidates.md#qualified-cargo-overrides)
for a valid placement, malformed inputs, incorrect identities and overlapping buffers.
`pathfinder_simd` omits its license files from the archive. The selected
revision supplies the [MIT](https://github.com/servo/pathfinder/blob/c1baff34ca00e0fa77d9f5ca015dbbdc0b5268c0/LICENSE-MIT)
and [Apache](https://github.com/servo/pathfinder/blob/c1baff34ca00e0fa77d9f5ca015dbbdc0b5268c0/LICENSE-APACHE)
instruments.

The [certificate integration](docs/implementation/static-memory/certificates.md)
fetches `lrat_isa` and CaDiCaL using [its pinned manifest](tools/memory-planner/certificates.json).
Both upstream MIT license texts are read and hashed before incorporation and
remain beside the downloaded source. FreeHold supplies the
[I/O harness](tools/memory-planner/native/certificates/checker_main.cpp).
The upstream LLVM checker and solver are fetched into the guest build lane.
Compiling the upstream generated LLVM is distinct from rebuilding its Isabelle
proofs. The integration records its parser, harness, compiler and runtime boundary
and makes no new HoldFast compiler or production admission claim.

The [resource contracts](docs/implementation/static-memory/resource-contracts.md)
adapt specification and accounting ideas from the cited literature. They import
no allocator implementation, Iris/VST proof library or donor runtime mechanism.
Their authored finite models are governed by this repository's license; no
upstream theorem is relicensed or claimed as an imported proof.

### Finite matrix-identity research inputs

The [rank-48 replay](docs/background/rank48-replay.md) reads six coefficient and
straight-line-program files from `jgdumas/plinopt` at
`c379f291329b834bbcd10607daed735048a817a9`, bound by the hashes in
[the input record](tools/matrix-identity/plinopt.json). The selected revision's
[CeCILL-B 1.0 license](https://github.com/jgdumas/plinopt/blob/c379f291329b834bbcd10607daed735048a817a9/Licence_CeCILL-B_V1-en.txt),
README and AUTHORS are read. The credited upstream authors are Jean-Guillaume
Dumas, Bruno Grenet, Clément Pernet and Alexandre Sedoglavic. Inputs are fetched
only for an explicitly requested experiment into a unique system temporary
directory, or supplied from an external directory; neither upstream source,
programs, coefficient files nor binaries are redistributed here. The independent
Python checker is authored here and interprets the input language as rational
data. Only input identities and the resulting check report are retained. This
use supplies no imported proof or production arithmetic implementation.

## Constant floor-division reference

The host [constant floor-division reference](docs/implementation/contracts/constant-floor-division.md)
adapts the parameter-selection and arithmetic algorithms from Ben Joffe's
[fastdiv](https://github.com/benjoffe/fastdiv/tree/608fda7a6ea7322a55b9fb848be5ab252a341194)
revision `608fda7a6ea7322a55b9fb848be5ab252a341194`, described in
[the article](https://www.benjoffe.com/fast-floordiv).
The selected revision's `LICENSE`, `algorithms/benjoffe.hpp` and
`algorithms/trivial.hpp` were read on 2026-10-30. Its MIT grant permits
adaptation and sublicensing with the copyright and permission notice retained.
The exact [license and notice](tools/fast-floordiv/LICENSE.md), SHA-256
`370ed53c2e927354f1a8b08662dc57c0967eab290d83cf8207a492434e21ba24`,
accompanies the adapted Python implementation. Authored integration, validation
and modifications use Apache-2.0; upstream portions retain MIT terms.

The tracked adaptation is developer tooling, distributed with this repository.
No upstream C++ headers, benchmark suite, binary or proof is incorporated.
RV64 output is an experimental arithmetic fragment; compiler admission,
source-to-byte correctness and target performance remain M1.3's obligations.

## Pinned as submodules

The Git index contains a gitlink for each component below, with no source files beneath it. Initializing a submodule obtains its code from the upstream under that component's terms.

Dependency updates resolve the development branches in [.gitmodules](.gitmodules) to fixed commits and review the licenses at changed pins. Nested submodules retain the revisions selected by their parent upstream. Historical measurements identify the editions actually built.

The [2026-12-31 review](docs/implementation/evidence/upstream-source-refresh-20261231.json)
compares every configured ref with the [previous selection](docs/implementation/evidence/upstream-source-refresh-20261230.json).
It records the changed pins, license and source comparisons, and the Perennial
exception. The [CHERI source review](docs/implementation/evidence/cheri-source-refresh-20261224.json)
covers the nested compiler and hardware revisions.
The November reviews retain the previous source comparisons and license
identities for the [model and proof references](docs/implementation/retained-evidence/submodules-20261108/model.json),
[NTT, Keccak and P256 proof sources](docs/implementation/retained-evidence/submodules-20261108/s2n-bignum.json)
and [LLVM](docs/implementation/retained-evidence/submodules-20261108/llvm-project.json).

Mocha's UART and primitive trees match the previous reading. The generated
register package records the new source revision. FreeHold stages its scalar
core from the separate `mocha_0.9.3` branch. Mocha's RVY 0.9.10 vendor lock
selects a core that fails the [width transforms](tools/rtl-width-transforms.json)
at the branch unit, CSR bank and other sites. The [RTL delta](docs/hardware/rtl-reparameterization-delta.md#1-what-is-read-and-at-which-revision)
distinguishes the interconnect and core sources. OpenTitan's SECDED assertion,
generator and [sensor contract](docs/hardware/environmental-fault-sensors.md)
inputs match the previous reading.

Perennial follows the last parent before [the removal of the PoWER source](https://github.com/mit-pdos/perennial/commit/eb748d43ea45304fe45665b8ae4d23ce89ecd5b0).
Its `src/program_proof/verus/wrs.v` and MIT license match the previous reading
byte for byte. The current `master` lacks this storage interface.

SECOMP's current reference differs from the M1.1 edition only in `README.md`.
The contained compiler and ABI measurements retain their historical start-from
identity. Katamaran's completed dependency trials likewise retain their tested
sources rather than claiming a new qualification from a reference update.
Comparison pins do not replace the curated ISA or qualify a new proof library.
Fiat-Crypto's incorporated headers and native build provenance are owned by the
[emission record](docs/implementation/fiat-crypto-emission.md).

The **Use** column records repository activity:

- **consumed:** a command under [tools/run.py](tools/run.py) opens the submodule's files.
- **read:** a person uses the pinned source to author the artifact identified in the Standing column; no tool opens the tree.
- **pinned to read later:** the pin reserves an edition for a future milestone.

The consumed rows cover all direct tool access. No proof under [proofs/](proofs/) or build under [model/](model/) directly accesses these pins. Update the Use cell when a tool begins doing so. Commands that require an uninitialized submodule report it by name.

| Submodule | Upstream | Pin | License | Standing | Use |
| --- | --- | --- | --- | --- | --- |
| `upstream/sail-riscv` | `riscv/sail-riscv` | `80e9be9c` | `BSD-2-Clause` | Comparison reference for the curated model. The completion log identifies the last semantic reconciliation; this pin does not replace the curated ISA. | read |
| `upstream/sail-cheri-riscv` | `CTSRD-CHERI/sail-cheri-riscv` | `db4f21d8` | `BSD-2-Clause` | Capability semantics oracle built by `run.py model oracle`. The selected revision attributes a special-register ASR fault to PCC. | consumed |
| `upstream/SECOMP` | `secure-compilation/SECOMP` | `cbef9c33` | INRIA Non-Commercial License Agreement, over a dual-licensed subset | CompCert fork measured in a separate, unpublished local repository. No build here invokes it. | read |
| `upstream/llvm-project` | `llvm/llvm-project` | `c1cc1f46`, on `main` | `Apache-2.0 WITH LLVM-exception` | Untrusted disassembly and object tooling for M1.4 to re-home to the frozen dialect, reusing the in-tree assembler's generated encoding and image composition. | pinned to read later |
| `upstream/cheri-rust` | `CHERIoT-Platform/cheri-rust` | `671b8a3a`, on `beta` | `Apache-2.0 OR MIT`, except as noted by `COPYRIGHT` and the dependency notices | Selected functional Rust producer baseline for R-18-014/R-18-015's future certifying Rust implementation; adapt its capability-aware compiler rather than construct that functional port anew. The donor is RV32E/CHERIoT, not the frozen target. No build here invokes it and no compiler, library or proof source is conveyed. | read |
| `upstream/mocha` | `lowRISC/mocha` | `059035e2`, on `main` | `Apache-2.0` for lowRISC content; vendored subtrees have the terms below | Bring-up SoC used to author the device and tag-fabric descriptions in [the RTL delta](docs/hardware/rtl-reparameterization-delta.md) and [provenance record](rtl/synthesis-provenance.md). `run.py rtl devicescheck` reads its UART register and status declarations. `run.py rtl elaborate` reads the primitive packages, assertion header and primitive libraries of its vendored OpenTitan tree, independently of Mocha’s own core selection. | consumed |
| `upstream/cva6-cheri` | `lowRISC/cva6-cheri` | `0c7b3adf`, on `mocha_0.9.3` | `SHL-0.51` at the root; file-specific `Apache-2.0 WITH SHL-2.0` and `Apache-2.0 WITH SHL-2.1` | C-class scalar datapath adapted to the 64+1-bit profile. `run.py rtl elaborate` builds the baseline and curated configurations. | consumed |
| `upstream/axi-cheri-tagcontroller` | `Capabilities-Limited/axi_cheri_tagcontroller` | `27fd079e` | `SHL-0.51` | Tag-fabric survey reference. The flat-store design in the RTL delta uses CVA6-CHERI's older nested pin, identified in the provenance record. | read |
| `upstream/opentitan` | `lowRISC/opentitan` | `70ac2dde`, on `master` | `Apache-2.0` | RoT peripheral reference. [The hardware proof-reuse survey](docs/assurance/proof-reuse/hardware.md) cites its SECDED assertions and generator at this pin. | read |
| `upstream/ibex` | `lowRISC/ibex` | `8dab66b5` | `Apache-2.0` | RoT functional reference. The [hardware survey](docs/assurance/proof-reuse/hardware.md#hw-10-cheriot-ibex-observational-rtlsail-verification) distinguishes its CHERIoT resumable NMI extension from the separately pinned formal artifact. | read |
| `upstream/cheriot-ibex` | `microsoft/cheriot-ibex` | `cc4b8873` | `Apache-2.0` | Conformance-methodology reference: its `dv/formal` carries the formal artifact [HW-10](docs/assurance/proof-reuse/hardware.md#hw-10-cheriot-ibex-observational-rtlsail-verification) reads. The profile does not adopt its RV32 capability encoding. The selected source includes the stack-zeroing stall fix and the later compressed HINT and tag-shadow range corrections. Formal replay remains unqualified. `lowRISC/ibex` `master` has carried the maintained CHERIoT v1.0 RTL since `f1cea015`, which the Ibex pin includes. That is a restructured integration: it renames the modules and drops cheriot-ibex's stack zeroing, TBRE revocation engine and legacy instruction formats, so the `dv/formal` artifact does not target it. Only the Microsoft fork supplies the reviewed formal interface. | read |
| `upstream/rupicola` | `mit-plv/rupicola` | `9d465a77` | `MIT` | Relational-compilation toolkit for the GC-free lowering review, with Bedrock2 as a nested submodule. The lowering switch uses released opam packages. | pinned to read later |
| `upstream/katamaran` | `katamaran-project/katamaran` | `55a09f9e` | `BSD-2-Clause` | Deferred separation-logic verifier using its own deep embedding rather than Sail; includes PR 73 import cleanup, universal-contract work, revised bitvector tactics and restructured RISC-V case studies. | pinned to read later |
| `upstream/sail-katamaran-backend` | `katamaran-project/sail-backend` | `2a5e85bf` | `BSD-2-Clause`, stated in packaging; see below | Translation backend for the Katamaran route. | pinned to read later |
| `upstream/cerise` | `logsem/cerise` | `9eb72e67` | `BSD-3-Clause`; `extra/` is `BSD-2-Clause` | Capability-machine contract and sentry-reasoning reference for the kernel milestone. | pinned to read later |
| `upstream/cerisier` | `logsem/cerisier` | `57ed584a` | `BSD-3-Clause`; `extra/` is `BSD-2-Clause` | Extension of that contract to local attestation. | pinned to read later |
| `upstream/sail-cheri-riscv-verif` | `CTSRD-CHERI/sail-cheri-riscv-verif` | `4da8fd10` | `BSD-2-Clause` | Source of [the transcribed property suite](model/model/unit_tests/cap_properties.sail), checked by `run.py model smt` at the frozen widths. No tool opens this pin; Isla is not installed. | read |
| `upstream/TestRIG` | `CTSRD-CHERI/TestRIG` | `70717956` | `BSD-2-Clause` | `LICENSE` reviewed at the pin. Its `RVFI-DII.md` informs [the local protocol codec](tools/vos/rvfi.py). The upstream engine is TestRIG's own submodule; no build here uses this pin. | read |
| `upstream/fiat-crypto` | `mit-plv/fiat-crypto` | `88d4884b` | `MIT OR Apache-2.0 OR BSD-1-Clause`; this project elects `Apache-2.0` under `COPYRIGHT` | Classical field-arithmetic generator. The locked-kernel derivation at this pin emits the tracked 32-bit 25519 and P256 inclusion headers; the generator and its dependencies remain external build inputs. | generated field headers incorporated |
| `upstream/hacl-star` | `hacl-star/hacl-star` | `f5572590` | `Apache-2.0` | Planned behavioral comparator from the F*/Low* lineage for classical primitives, among them SHA-2, SHA-3, HMAC, HKDF, ChaCha20-Poly1305, AES-GCM, X25519, Ed25519 signatures, P256 ECDSA and ECDH, and secp256k1 ECDSA. Its AES-GCM exists only as Vale assembly for x86-64 and ppc64le (`dist/gcc-compatible/aesgcm-*`), so the aarch64 guest cannot run that comparison. Its only post-quantum code is FrodoKEM; it carries no ML-KEM, ML-DSA or SLH-DSA. No differential run, build, copying, or extraction occurs here. | pinned to read later |
| `upstream/libjade` | `formosa-crypto/formosa-libjade` | `6446919b` | `CC0-1.0 OR Apache-2.0` | Planned independent comparator from the Jasmin/EasyCrypt lineage. The maintained repository includes FIPS 202, ML-KEM-1024 and ML-DSA-87 implementations for x86-64 with AVX2. Its benchmark submodules remain external. FreeHold has not built or qualified the implementations. | pinned to read later |
| `upstream/perennial` | `mit-pdos/perennial` | `a6e069e3` | `MIT` | Selected Rocq PoWER write/crash-interface source for M5.3d's later storage refinement. The pinned `LICENSE` has an unnamed 2021 copyright notice, which an incorporation must preserve. The local bit-tear relation, exact assumptions and locked-prover compatibility remain unqualified; no Goose runtime or proof dependency is incorporated. | read |
| `upstream/s2n-bignum` | `awslabs/s2n-bignum` | `e4063e2e` | `Apache-2.0 OR ISC OR MIT-0` | Exact NTT and Keccak functional/public-event proof reference for M3.4b and M7.1f. The root license offers the stated choices; component notices still apply. Its HOL Light/AArch64 or x86 proofs supply no CHERI-Sail theorem or admitted assembly leaf. | read |
| `upstream/vasn` | `zhouxt1/vasn` | `5db5727c` | `MIT` | Source and independent PER-oracle candidate for R-18-029's unpriced ASN.1-to-Narcissus front end. The license credits Xiaotian Zhou, 2026. No Verus runtime, SSE2 leaf, schema, generated parser or proof dependency is incorporated. | read |
| `upstream/fiat` | `mit-plv/fiat` | `77f43f5d` | `MIT`. Its nested `etc/coq-scripts` helper has a separate MIT notice. | Narcissus reference for U-13. The [locked-prover trial](docs/assurance/proof-reuse/parsers.md#narcissus-locked-prover-trial) records the notices and the failure to compile the ARP decoder. Only the parent Git reference is distributed here. | read |

### Proof source binding scope

The reference pins above select the exact source editions in the [reuse binding handoff](docs/implementation/reuse-source-bindings.md). The 2026-12-30 review covers Perennial and s2n-bignum. The vasn reading dates to 2026-10-23. The selected texts are Perennial's [LICENSE](https://github.com/mit-pdos/perennial/blob/a6e069e3239e722613b915a6d37baaef8fab3068/LICENSE), s2n-bignum's [LICENSE](https://github.com/awslabs/s2n-bignum/blob/e4063e2e02299f490a8acff83d18baa16cc6b762/LICENSE), and vasn's [LICENSE](https://github.com/zhouxt1/vasn/blob/5db5727c06a3e996be6f87c3f0fa19d37817b739/LICENSE). Only URLs and gitlinks are distributed here. Initializing one obtains external source under its own terms; no recursive dependency, package, binary or foreign-prover verdict is admitted by the pin. Implementation, extraction or redistribution requires the selected closure's own license and semantic qualification at its existing owner. The Perennial selection retains the Rocq crash interface rather than its default Lean branch.

### RTL license scope

The pinned RTL sources have the license scope below. The [Solderpad review](#the-rtl-substrate) covers the hardware-license family.

**Mocha.** The [README](https://github.com/lowRISC/mocha/blob/059035e27d68898b460ed96a055d5c7176648e83/README.md#license) gives Apache-2.0 as the default. The root `REUSE.toml` assigns that license to the listed lock, JSON, Markdown, notice and documentation files for lowRISC and contributors (COSMIC project). The applicable texts are in `LICENSES/`. The separate `hw/vendor/REUSE.toml` assigns:

- CHERI-CVA6: `SHL-0.51 OR Apache-2.0 OR BSD-3-Clause`.
- Tag controller and PULP AXI, AXI-LLC, register-interface, debug, and atomics blocks: `SHL-0.51`.
- High-performance data cache: `Apache-2.0 WITH SHL-2.1`.
- Ethernet block: `MIT`.
- Vendored OpenTitan and its patches: `Apache-2.0`, credited to lowRISC Contributors.
- CVFPU and the floating-point divide and square-root unit: `SHL-0.51`. CVFPU’s OpenC910 and OpenE906 subtrees carry separate `Apache-2.0` annotations.
- UART 16550: `Apache-2.0`, credited to lowRISC and contributors (COSMIC project).

The selected [NOTICE](https://github.com/lowRISC/mocha/blob/059035e27d68898b460ed96a055d5c7176648e83/NOTICE) identifies the COSMIC and OpenTitan projects.

The OpenTitan subtree, `hw/vendor/lowrisc_ip/`, supplies platform devices. Its `ip/` directory includes `rom_ctrl`, `uart`, `entropy_src`, `i2c`, `kmac`, `lc_ctrl`, the `prim` families, `rv_core_pkg`, `rv_timer`, `spi_device`, `spi_host`, and `tlul`. Its `ip_templates/` includes `alert_handler`, `clkmgr`, `gpio`, `pwrmgr`, `rstmgr`, and `rv_plic`. The primitive files carry OpenTitan's own `Apache-2.0` headers. Mocha's [primitive patches](https://github.com/lowRISC/mocha/tree/059035e27d68898b460ed96a055d5c7176648e83/hw/vendor/patches/lowrisc_ip/prim) include an assertion change in `prim_fifo_async.sv`. The elaboration inputs come from Mocha's vendored tree.

The manifest does not annotate `hw/vendor/lint/` or `hw/vendor/sonata_system/`. Each waiver and DPI simulation file in those directories at the selected revision carries a lowRISC copyright notice and `SPDX-License-Identifier: Apache-2.0`.

**CHERI-CVA6.** The root Solderpad v0.51 license governs files without a separate tag. Tagged files use `SHL-0.51`, `Apache-2.0 WITH SHL-2.0`, or `Apache-2.0 WITH SHL-2.1`. Each instrument permits an Apache-2.0 election, covering the complete datapath.

### Compiler and emulator references

**LLVM.** `LICENSE.TXT` states `Apache-2.0 WITH LLVM-exception`. The exception waives Apache sections 4(a), 4(b), and 4(d) for covered portions embedded in object form through compilation. The submodule remains uninitialized pending its milestone; `git submodule update --init upstream/llvm-project` obtains it.

**SECOMP.** [CompCert and SECOMP](#compcert-and-secomp) records the license decomposition. The older GitHub path, `secure-compilation/CompCert`, redirects to SECOMP and identifies the same project cited by the PriSC'23 abstract.

**Emulator references.** The struck M2 experiment retains its immutable upstream readings in the [completion record](docs/implementation/completion-log.md#m21-fork-cheri-qemu-and-narrow-compressed-capabilities). The last comparison editions were [CHERI-QEMU `d0bb921c`](https://github.com/CTSRD-CHERI/qemu/commit/d0bb921cd6d34d1f8f4b3dafd279aa571795c938) and [compressed capabilities `5b3dfd25`](https://github.com/CTSRD-CHERI/cheri-compressed-cap/commit/5b3dfd25ae49a62594477ba25be1371d29774cf9). QEMU's `LICENSE` supplies the decomposition under [development tools](#development-tools-contained-by-use).

The `cheri-compressed-cap` root notice contains the placeholder `Copyright (c) 2018 (holder)`; its developed-by text attributes the work to SRI International and the University of Cambridge Computer Laboratory. Retain that notice as supplied. Library headers state BSD-2-Clause, untagged files use the root terms, and `test/FuzzedDataProvider.h` uses `Apache-2.0 WITH LLVM-exception`. The narrowing does not use that fuzz-harness file.

### Proof and lowering references

The pinned editions have the following terms.

**Rupicola and Bedrock2.** Each root `LICENSE` is MIT and identifies its authors through `AUTHORS`: Rupicola, copyright 2019; Bedrock2, copyright 2017-2021. Bedrock2 is Rupicola's nested submodule. These terms permit the independent rebuilding contemplated by the lowering route.

**Katamaran and its Sail backend.** Katamaran's `LICENSE` is BSD-2-Clause, copyright 2019 Dominique Devriese, Georgy Lukyanov, Sander Huyghebaert, and Steven Keuchel, developed at the Vrije Universiteit Brussel Software Languages Lab.

At the selected `55a09f9e712608bd92075d5247f60595d5de7edf` reference, the
license has SHA-256
`6b961710f8d256461e624d0659fbaade43505b2ae709f91c8f0c3e34a08d010a`.
The reference includes PR 73's unused `Program.Equality` import removal and later
universal-contract and shallow-executor soundness work, revised bitvector tactics
and restructured RISC-V case studies. `theories/Notations.v`
remains byte-identical to the preceding reference. This gitlink remains a
source reference for the separately commissioned machine-logic continuation;
no Katamaran source, compiled library or binary is redistributed or accepted
as a proof dependency by this update. Historical dependency-trial identities
and their qualification refusals remain unchanged.

The Sail backend's `default.nix` now covers the plugin and its embedded libraries, including `nanosail` and `microsail`, in one package. It and `monads.nix` both declare `licenses.bsd2`. There is no standalone software license or notice file; `COPYING` licenses `docs/katamaran_logo.svg` under `CC-BY-SA-4.0`. `dune-project` names Marius Goyet, Frederic Vogels, and Tex Schönlank and omits a license stanza. The recorded review accepts the packaging grant as BSD-2-Clause and requires a redistribution notice using that authorship information if vendored.

**Cerise and Cerisier.** Each root `LICENSE` states BSD-3-Clause except for `extra/`. That directory contains coqdoc theming under its own BSD-2-Clause `extra/LICENSE`, copyright 2016 Tobias Tebbi. The proof developments remain under BSD-3-Clause.

Both pins nest `logsem/machine_utils` at the head of its `cerise` branch, and [Griotte's artifact](https://github.com/logsem/griotte) nests the head of its `griotte` branch. Neither revision carries a license instrument: there is no `LICENSE` or `COPYING`, the `opam` file has no `license` field and names `anonymous` authors, and the source files carry no notice. Its terms are therefore unestablished; the parents' grant to "all files in this development" does not settle a separately published repository. Any replay or incorporation, including the [Cerise](docs/assurance/proof-reuse/hardware.md#hw-05-cerise-universal-contract-and-sentry-encapsulation) and Cerisier replays and R-15-069's Griotte qualification, first needs first-party terms: an upstream license file, or a maintainer statement that a parent's grant covers it.

**Capability-helper properties.** The BSD-2-Clause notice credits Thomas Bauereiss, Robert Norton-Wright, Jessica Clarke, Prashanth Mundkur, and Alexander Richardson, copyright 2019-2021, with development at SRI International and the University of Cambridge Computer Laboratory. The upstream `smt` target asks a solver whether each property's negation is satisfiable; `check_properties` uses Isla. Locally, `run.py model smt` checks the [transcribed suite](model/model/unit_tests/cap_properties.sail). The separate [capability unit tests](model/model/unit_tests/test_capability.sail) provide regression checks at selected values. Isla is not installed, and no tool reads the upstream pin directly.

**Cryptography references.** Fiat-Crypto's election is in `COPYRIGHT`, libjade's SPDX expression in `LICENSE` with texts under `LICENSES/`, and HACL*'s Apache text in `LICENSE`. Their use and unresolved questions appear under [cryptography upstreams](#the-cryptography-upstreams).

## Used by the build, not conveyed

The [pilot plan](PLAN.md#sequencing) pins the external HoldFast first-slice
harness, its packet-validator binding and Clight checkers, the copy-service
trial driver, the Stage 0 exporter and its packet, slot, payload and
allocation proof replays. FreeHold retains the resource observations and
digests of the linked interface files and translated packet executions.
The linked proof units and relocated executables stay in native build
storage or temporary directories.
The pilot review index records the changed source digests and binds the
portable handoff to the proof reports and native exports.
The bounded pool checker and the optional interface mapping and proof
commands run in the external toolchain. FreeHold retains the pool histories
and reports, the exported interface bytes, and locks and assurance reports
for the interfaces and their review client. The mapper sources and
generated proof units stay in that toolchain. FreeHold owns the
[indexed staging client](tools/holdfast/Stage.hf) and its host observer.
The replay retains the lowering receipt and transcript digests. The
generated C and test binaries stay in temporary native storage.
The [CIC credit trial](docs/assurance/cic-checker-qualification.md#native-wire-differential)
optionally compiles [the pinned resource laws](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/rocq/resource_credits.v)
in temporary native storage. FreeHold distributes the client only.
That revision's [license manifest](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/REUSE.toml)
assigns Apache-2.0 to the tools and examples and adds `holdfast.tests.toml`
to that assignment. The license texts match the previous pilot revision.
FreeHold checks each
assembler input in the packet receipt against the [CheriAsm pin from the
reviewed HoldFast revision](tools/holdfast/packet-cheriasm-pin.json).
The assembler sources stay in the external toolchain. FreeHold can update
its [own assembler pin](tools/cheriasm-pin.json) independently.
The GitHub mark in `docs/github.svg` and the web
assets stay in the external checkout. HoldFast builds its parser generator and checked
parser support from the same [Menhir fork revision](https://github.com/symbiogenesis/Menhir/tree/3f178a1fe1fb22edde7fc8333864d1dcf4997256).
The [generator license](https://github.com/symbiogenesis/Menhir/blob/3f178a1fe1fb22edde7fc8333864d1dcf4997256/LICENSE)
is GPL-2.0-only and the [Rocq support library](https://github.com/symbiogenesis/Menhir/blob/3f178a1fe1fb22edde7fc8333864d1dcf4997256/coq-menhirlib/LICENSE)
is LGPL-3.0-or-later. FreeHold retains harness and binding reports,
simulator traces and compiler-input digests as development evidence. The packet
binding report includes the complete hexadecimal source, declaration spans
and hexadecimal C lowering of `examples/first_slice.hf`
(copyright 2026 Edward Miller, Apache-2.0). The packet bundle also retains
the Clight text dump of this lowering, the typed-site report, observed
expression annotations, checksum reader and caller operations, loop and decision statements
and proof identities. It includes the full synchronous C generated from the
same Apache-2.0 example and the lowering inspection snapshot with its source map.
The native IR bundles retain digests, structural counts, proof inventories,
frame bounds and ordered access observations. Both generations of raw IR,
the projected Rocq units, the extracted service evaluator and its OCaml
driver stay in native build storage. The
[representation replay](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/THIRD-PARTY.md#freehold-clight-proof-replay)
builds a private copy of the Q39 compiler with an observer at the typed
Clight print site. The [checksum call replay](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#packet-clight-call)
observes the helper body and call. The [caller and loop replays](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#packet-clight-loop)
extend the same observer through the checksum return. The [decision replay](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#packet-clight-decision)
follows the comparison in the calling validator and checks the scrubbed
memory at entry to the checksum rejection block. The [header replay](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#packet-clight-header)
covers the length and disjointness checks, scrub, header reads, guards
and all four error returns. The [compiler instance](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#packet-compiler-instance)
specializes `common/Events.v` in a private CompCert build. FreeHold retains
the observed operation and instruction inventories, excluded sites, source
and proof identities, assumptions and refusal results. The
[protected histories](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/README.md#protected-packet-histories)
include the development simulator traces and their proof report. The
modified compiler sources, instrumented executable, linked
libraries and CompCert proof dependencies stay in native build storage
under the [contained evaluation terms](#compcert-and-secomp).
The [native parser identity](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/tools/toolchain/native_runtime.py)
binds the host loader and its selected libraries alongside the executable.
The full HoldFast sources, compiled parser, generated proofs and executables
stay in the external checkout and native build storage. [HoldFast parser licensing record](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/THIRD-PARTY.md#development-parser-generator)

### GMP, linked into the golden emulator

GMP is offered as `LGPL-3.0-or-later OR GPL-2.0-or-later`. The Sail C runtime uses it for arbitrary-precision arithmetic, making `sail_riscv_sim` a Combined Work under the LGPL. The emulator is built for verification. The manual [model snapshot route](tools/ci/README.md#hosted-model-snapshots) conveys an internal CI artifact with the model/dependency/runtime notices, a prominent GMP-use notice, LGPL-3/GPL-3 texts and its dynamic-library inventory; no GMP library binary is included. It requires replaceable dynamic system GMP, permitting a compatible modified library. No emulator binary is tracked or included in a device release here.

Distributing that executable would require the applicable notices, license text, and a means for recipients to use a modified GMP. The build provides these acquisition paths:

- `model/CMakeLists.txt` uses `find_package(GMP)` by default. [The model command](tools/vos/cli/model.py) explicitly passes `-DDOWNLOAD_GMP=FALSE`, and [the Sail rig](tools/vos/sailrig.py) links `-lgmp`.
- `DOWNLOAD_GMP=ON` fetches a source tarball using a tracked SHA256 and links the resulting static `libgmp.a`. The vendored `build_simulator.sh` defaults to this path; repository tooling does not invoke it.

Both linking forms require review before binary distribution. A replaceable system library supports substitution directly; static linking requires a relinkable application form. This distribution question remains relevant to the [implementation plan](PLAN.md)'s reproducible bootstrap.

The snapshot also uses the system GNU C Library and GCC runtimes. The
[2026-10-19 installed-instrument reading](docs/implementation/retained-evidence/dependencies-20261019/runtime-notices/audit.json),
SHA-256 `a5854f4fd60d5125685365ae8ebcf9b5db42fc6d33ae2741df870ebbef8ef933`,
reads libc6's default LGPL-2.1-or-later grant and per-file exceptions, and the
libstdc++/libgcc GPL-3.0-or-later grant with GCC Runtime Library Exception 3.1.
Artifacts carry prominent use notices, the actual installed package copyrights
and LGPL-2.1/GPL-3 texts. Packaging identifies each selected shared library by
resolved path, hash, package, version and notice hash, and refuses an additional
unreviewed dynamic dependency. Shared libraries stay replaceable and external;
no glibc or GCC runtime binary is bundled. The hosted record uses the runner's
own installed versions rather than relabelling this local reading.

### The Fiat-Crypto generator's own build

Generator dependencies and generated output have separate licensing records.
The selected generator is `mit-plv/fiat-crypto` at
`88d4884b1206953d47654a6d91b0fab7849a4866`, built in an isolated native tree
under the locked proof switch.
The [emission manifest](tools/generated/fiat-crypto/manifest.json) owns every
nested revision and archive hash. Every parent and nested license instrument
digest matches the 2026-10-19
[license receipt](docs/implementation/retained-evidence/dependencies-20261019/fiat/licenses.json)
byte for byte.

- **Fiat and Rewriter:** `COPYRIGHT` offers MIT / Apache-2.0 / BSD-1-Clause;
  Apache-2.0 is elected, with the applicable `LICENSE-APACHE` and `AUTHORS` notices.
- **Coqprime:** `LICENSE` states LGPL-2.1.
- **Coqutil, Rupicola, Bedrock2 and coq-scripts:** their own `LICENSE` files state MIT.
- **Kami and riscv-coq:** their own instruments state MIT and BSD-3-Clause,
  respectively; neither contributes proof objects under `SKIP_BEDROCK2=1`.

The sources, archives, libraries, proof objects and standalone generator remain
external build inputs. Only the two C field inclusion headers are incorporated,
retaining Fiat's authorship, every raw generator notice and the reproducible
Apache-2.0 provenance wrapper. Generated C is output of the generator;
Coqprime's presence in the build does not by itself apply its license to that
output. Whether Coqprime code survives extraction into the standalone OCaml
binary remains unresolved; extraction review is required before distributing
that binary. The [emission and replay record](docs/implementation/fiat-crypto-emission.md#current-2026-12-24-emission-and-replay)
owns build identity, reproducibility and the bounded integer comparisons.

### WAH host comparison

The optional [host import replay](docs/implementation/contracts/wasm-execution.md#host-import-replay)
uses only the separately supplied [WAH header](https://github.com/lifthrasiir/wah/blob/0ababf3884b6d5d194096f8f191e414d54444d58/wah.h)
at `0ababf3884b6d5d194096f8f191e414d54444d58`.
Kang Seonghoon disclaims copyright in [LICENSE.txt](https://github.com/lifthrasiir/wah/blob/0ababf3884b6d5d194096f8f191e414d54444d58/LICENSE.txt)
and offers MIT-0 where disclaimer is unavailable. The header and
[README](https://github.com/lifthrasiir/wah/blob/0ababf3884b6d5d194096f8f191e414d54444d58/README.md#license)
identify the public-domain offer. The [offline runner](tools/wah-trial/run.sh)
verifies the header digest and compiles a temporary host executable.
Neither file is redistributed or required by the build. The fixture and
runner are original FreeHold code.

### Compatibility trial and API reuse readings

The [CertiRocq bootstrap backport](tools/opam/certirocq-hdval-adoption.md)
selects only PR 167's four C-header changes over the existing release for
local qualification. The release and merged revision's own `LICENSE.md`
were read on 2026-10-20: both carry the same MIT instrument, SHA-256
`136a03804522ebaa80a74f76798083823ad4d81016d03d60c60f7cb90cb38aaf`.
The four changed bootstrap files state no separate terms. The patch is fetched
by immutable commit and checksum, with no upstream source or executable
redistributed. The production snapshot changes only after the contract's
acceptance; the archive's other file-specific terms remain those recorded below.

The [CertiRocq compatibility trial](tools/opam/certirocq-compatibility.md) uses
its immutable sources only for local research in a private native prefix.
Their actual instruments and in-file notices were read on 2026-10-19 before
building: CertiRocq and MetaRocq retain their MIT instruments and the file-specific
terms inventoried in the production rows below; the selected MetaRocq still
carries the BedRock exception reference without its text. WasmCert's MIT
instrument expressly identifies its `src/Parray/` as LGPL, while those copied
Rocq sources themselves name LGPL version 2.1. Equations is LGPL-2.1-only,
MathComp's `LICENCE` is CeCILL-B, and parseque's `LICENSE` is MIT. Menhir and
CompCert retain the exact release archives and use terms recorded below.
No upstream source, plugin, compiler or generated binary is distributed by
this trial. A compatibility result supplies no production-carriage permission
or proof verdict.

Q34g's [collector client-interface reading](docs/assurance/proof-reuse/parsers.md#guest-collector-proof-starting-point)
uses CertiGraph `e42b44f4aad981210d56f9fa228414f09efd687c`; its own instrument states MIT. The 2026 paper's older `v2.0` reference supplies no
dependency downgrade or substitute qualification. Q34h's future guest-producer
review reads xcc `df499b0cb850ff0cbc790ae26e4f87b5ef08a30b`, whose own instrument states MIT. These are advisory API/build-target readings only; no source,
proof or package is incorporated or conveyed from either repository by them.

### Markdown validation libraries

The [development tools inventory](#development-tools-contained-by-use) records the reviewed CommonMark parser releases and their MIT notices. The host fetches `markdown-it-py` and `mdurl` through the [locked Python environment](tools/uv.lock). Neither package enters the verified system or its proof assumptions.

[rumdl](#development-tools-contained-by-use) checks Markdown table syntax. The adapter verifies the release archive and extracted executable in the managed host environment. Windows ARM64 runs the published x64 executable through Windows emulation.

Lychee 0.25.0, release commit `b11605dbfbbf36c665822b03e454b6ddb46b6cf0`, supplies offline local-file and fragment checking. Its [MIT licence](https://github.com/lycheeverse/lychee/blob/b11605dbfbbf36c665822b03e454b6ddb46b6cf0/LICENSE-MIT), SHA-256 `7175e5dd1db3111bbab4e5bafcab2544780452bb6ca8f347b0187446498630d1`, and [Apache licence](https://github.com/lycheeverse/lychee/blob/b11605dbfbbf36c665822b03e454b6ddb46b6cf0/LICENSE-APACHE), SHA-256 `992df51ac0d6b07c1d7cb310dbeb60ed72b03a6a937779b273f82bdb6a757f6f`, were read on 2026-12-31. The release offers `MIT OR Apache-2.0`; its notices credit the lychee maintainers. The adapter downloads verified release archives into the managed host environment and extracts only the hash-bound executable. Windows ARM64 uses the published x64 executable through Windows emulation. No Lychee source, archive or executable is redistributed here; this development check supplies no platform proof assumption.

### MarkGuard

FreeHold uses [MarkGuard](https://github.com/symbiogenesis/MarkGuard) to check
license marks and file kinds on the host. The [pin](tools/markguard.json)
records the reviewed commit and package hashes. The [loader](tools/vos/markguard_pin.py)
verifies the package outside the checkout. FreeHold does not redistribute it.
MarkGuard uses the Apache-2.0 license. Its notice credits Edward Miller,
copyright 2026, and identifies HoldFast and FreeHold as the original projects.
[Update procedure](tools/README.md#updating-markguard)

### Optional REUSE audit

The [licensing command](tools/README.md#licensing-checks) can run a separately
installed [FSFE REUSE tool](https://pypi.org/project/reuse/6.3.0/).
Its CLI carries `GPL-3.0-or-later`. The package metadata also lists `Apache-2.0`,
`CC0-1.0` and `CC-BY-SA-4.0` for bundled material. FreeHold reads the process's
JSON output and redistributes none of that package or its dependencies.

### Development tools, contained by use
<!-- generated:development-tools -->

**Rocq Stdlib.** [MemoryPlan.v](proofs/MemoryPlan.v) references separately installed `PeanoNat.Nat` theorems. The reviewed V9.2.0 edition is `8dd155bc10529814202f8f4c643e5ae6c2c88fa6`. Its [LICENSE](https://github.com/rocq-prover/stdlib/blob/8dd155bc10529814202f8f4c643e5ae6c2c88fa6/LICENSE) and [PeanoNat header](https://github.com/rocq-prover/stdlib/blob/8dd155bc10529814202f8f4c643e5ae6c2c88fa6/theories/Arith/PeanoNat.v) state LGPL version 2.1 and credit the Rocq Development Team, INRIA, CNRS, contributors, and Evgeny Makarov. The proof-switch lock fixes the installed version. Project adapters copy no upstream proof scripts, and neither Stdlib nor compiled proof objects are distributed here. Distribution of the library or a combined artifact would require review of the LGPL source, notice, and modification or relinking obligations. [The reuse record](docs/assurance/proof-reuse/foundations.md#f01-rocq-stdlib-arithmetic-integrated-by-reference) identifies theorem references and transitive assumptions.

**Sail's Rocq support library.** [The model's Rocq support file](model/handwritten_support/riscv_extras.v) and the Rocq definitions Sail emits from the model require `rocq-sail-stdpp`, which `rems-project/coq-sail` publishes paired with Sail releases, each release conflicting with every Sail but its own version. The reviewed release is 0.20.3, the one paired with the locked Sail: the tag `0.20.3`, fetched as [its release archive](https://github.com/rems-project/coq-sail/archive/refs/tags/0.20.3.tar.gz) under the opam checksum. Its [LICENSE](https://github.com/rems-project/coq-sail/blob/0.20.3/LICENSE), SHA-256 `9e52d88fe1802beb469e538b8c026ff5e7f9413ef06cd3ce898ee3928ae24df0`, states BSD-2-Clause and credits the Sail authors. The package's dependency `rocq-stdpp-bitvector` 1.13.0 is the std++ tag `stdpp-1.13.0`, whose [LICENSE](https://github.com/rocq-iris/stdpp/blob/stdpp-1.13.0/LICENSE), SHA-256 `bc4fe79f9b7f78bc6e4e61e1f7c430b1e413b82de4aacb9355ade5e43bad2a69`, states BSD-3-Clause and credits the std++ developers and contributors. [The canonical-term record](docs/assurance/canonical-machine-term.md) reads both sources for the assumptions they load. Neither is installed in a project switch: [the opam guide](tools/opam/README.md) owns their return to the proof switch, and no compiled object from either is tracked or distributed here. The source-derived evidence retained under BSD-2-Clause is Q35g's diff and Q35n's explicitly mapped records below, each with the exact release notice, as [the licensing map](COPYRIGHT.md#the-map) states.

Q35n additionally retains a syntax-only diff, printed declaration readings and
verbatim package metadata from that exact coq-sail release under BSD-2-Clause,
with its unchanged notice in
`docs/implementation/retained-evidence/q35n-20261013/Sail-Support-LICENSE`.
The standalone hosted qualification route distributes metadata receipts and a
full frozen snapshot containing the two reviewed BSD-2-Clause patches and that
notice. It distributes no dependency source tree or compiled library object.
Its authored probes and qualification controller follow the original-file map.
The project proof-switch lock remains unchanged until actual consumer acceptance.
The native census continuation also reads the locked Stdlib installation,
whose package metadata and inspected release `LICENSE` declare
`LGPL-2.1-only`. The immutable source is
[the exact Stdlib release archive](https://github.com/coq/stdlib/releases/download/V9.2.0/stdlib-9.2.0.tar.gz),
SHA512 `9160776b4e3097a10008a469752c1459d35298fca2b78c61fdbe023ca41085b4bb88cdc12c77f5dae1166bf6b74671f0afe415ff58f6f102bea716361d52755a`;
the inspected license has SHA256
`d4594b82f4d50840df6a7e9d14132a8c0a3cc05d0ac46d15310a264a1f75447e`.
The inspected `Eqdep_dec.v` and finite-map source headers credit INRIA, CNRS and
contributors and carry those same LGPL terms. These installed libraries remain native
inputs. The [census wire contract](tools/rocq-census/SCHEMA.md#required-metadata-and-finite-resolver-domain)
retains declaration metadata, native references and strong source/instantiated body
identities; it exports no transparent implementation body AST or source text.
Complete body encodings exist only in native memory during digest and reference
collection. The original producer uses installed APIs and copies no library
implementation. This continuation changes neither the licensing map nor the
qualification status of the installed libraries.
Q35p retains the model-derived minimal memory/tag reproducer and its generated
outputs, paired coq-sail interface excerpts, and locked Sail library/runtime
excerpts in `docs/implementation/retained-evidence/close3-q35p-20261013/`.
The selected model, CHERI, locked Sail and paired support notices are
retained beside those BSD-2-Clause excerpts.
Authored reproducer scaffolding uses the same terms. The licensing map names
each source-derived file; no complete canonical term, dependency source tree or
compiled object is distributed.
Q35o's scoped emitter trial retains a syntax-only diff to the locked Sail's
`src/sail_coq_backend/pretty_print_coq.ml` at `3df54034910b31a1e00d948ee965b2e9603d68e0`,
printed declarations and canonical imports in
`docs/implementation/retained-evidence/q35o-scope-20261023/`.
The selected file's BSD-2-Clause header and release notice were read before
incorporation. The bundle retains the exact `LICENSE.sail` and `LICENSE.model`
notices. Authored backend modifications use the same terms. The authored notation
controls follow the original-file map. The private plugin and complete canonical
outputs remain native and untracked.
The [isolated V1 tag candidate](tools/sail-tag-outcomes/README.md) distributes a
diff to the same reviewed coq-sail release, printed interface readings and unchanged
model-derived reproducer outputs in
`docs/implementation/retained-evidence/reuse-wire-tags-20261023/`. These files retain
BSD-2-Clause terms and the exact support, model, CHERI and Sail notices beside them;
authored changes to the support use those terms. Its original finite-map interpreter,
controls and replay helper follow the original-file map. Strict private compilation
and bounded caller proofs do not install the candidate, change the production
support recipe, or qualify its complete assumption and canonical-consumer joins.

Tools used to observe, execute, or accelerate a build do not automatically license its output. Non-commercial restrictions also govern use, even where nothing is distributed.

| Tool | License | Standing |
| --- | --- | --- |
| CHERI-QEMU fork | `GPL-2.0`, with file-specific terms below | Historical source for the struck [M2 experiment](docs/implementation/completion-log.md#m2--fast-emulator-struck). |
| Verilator | `LGPL-3.0-only OR Artistic-2.0`, at the recipient's option | Elaborates and simulates RTL, pinned at **5.054**. The selected `v5.054` source archive and its `LICENSE` and `README.rst` were read on 2026-11-03; the latter states LGPL-3.0-only OR Artistic-2.0. The archive identity is recorded in [the dependency review](docs/implementation/evidence/verilator-20261103.json). Native RTL qualification remains with Guest CI. |
| Node.js | `MIT`, with dependency notices in the upstream `LICENSE` | Runs the independent Wasm comparison and Docker smoke checks. [The runtime helper](tools/wasm-oracle/node.sh) pins its release, verifies the official archive hash, and installs it under a versioned project prefix. The upstream `LICENSE` at `v26.15.1`, blob `5987b4664195746b91e21677f5b68defebab86fc`, SHA-256 `1566d3e45ef9276ddbf693d9eb7e4fa60d25261c13f9feebb800158294d88cc8`, was read at [the release commit](https://github.com/nodejs/node/blob/941629326e97614302fbb7094fc4881da338ca26/LICENSE). The bundled notices update the Unicode copyright years and identify zlib 1.4. No Node.js source or binary is redistributed here. |
| Wasmtime | `Apache-2.0 WITH LLVM-exception` | The [native Wasm oracle](tools/wasm-oracle/README.md#wasmtime-trial) runs [Wasmtime 51.0.0](https://pypi.org/project/wasmtime/51.0.0/) under the locked Linux `wasm` group. On 2026-12-27 the x86_64 and aarch64 manylinux wheels' `LICENSE` files matched (SHA-256 `268872b9816f90fd8e85db5a28d33f8150ebb8dd016653fb39ef1f94f2686bc5`), including the LLVM exceptions. Each wheel bundles a native library. No binding, runtime or wheel is distributed here. |
| prek | `MIT` with adaptations under `MIT` and `Apache-2.0` | Runs the model's hooks, which Host CI's model-hooks job runs over `model/`. [tools/pyproject.toml](tools/pyproject.toml)'s `model` group pins the Rust runner and [tools/uv.lock](tools/uv.lock) records its wheel hashes, with no Python runtime dependencies. The reviewed `v0.6.2` tag at commit `8b60ba11d50f6c73a33886d70a78876893a6b925` carries [LICENSE](https://github.com/j178/prek/blob/8b60ba11d50f6c73a33886d70a78876893a6b925/LICENSE), blob `345dbe469e04ab68abbd523d427d4caabd80b6ad` and SHA-256 `08215c44c901c7edf78c3a2b1e02558b0646a3ffa8161be0c112acfd3fb0c100`, read on 2026-12-24 and crediting j178, copyright 2024. The wheel declares `License-Expression: MIT` and includes the same license and [THIRD_PARTY_NOTICES](https://github.com/j178/prek/blob/8b60ba11d50f6c73a33886d70a78876893a6b925/THIRD_PARTY_NOTICES), blob `fb7e4050386ce38fe84f97ccc6b56ef3c62fe057` and SHA-256 `b848df6c325a0073d56eb5369b18c7883d0df559358fe722d3932b70ba7dbb0b`. The notices cover MIT adaptations including pre-commit and identify, and Apache-2.0 code adapted from OpenTelemetry Java instrumentation. Its bundled CycloneDX SBOM lists permissive licenses or a permissive option for each statically linked Rust crate. No runner source or executable is redistributed here. |
| GitHub CLI | `MIT` | The runner-supplied `gh` reads guest workflow history to skip unchanged successful revisions. The reviewed [v2.103.3 LICENSE](https://github.com/cli/cli/blob/v2.103.3/LICENSE), blob `b6a58a9572cbd7e4550f8205a9c4fd199cd442f2`, credits GitHub; the installed version follows the runner image, so a later image's release is compared against that blob. No CLI source or executable is redistributed here. |
| zizmor | `MIT` | Host CI audits the workflows' security offline. [tools/pyproject.toml](tools/pyproject.toml)'s `workflows` group pins it and [tools/uv.lock](tools/uv.lock) records its wheel hashes. The reviewed **1.33.1** release's [LICENSE](https://github.com/zizmorcore/zizmor/blob/v1.33.1/LICENSE), blob `491f2b2c09f25968b9554948aa7f9b33708aa23a` and SHA-256 `a6fd1bd18da7cec8284639d5b0d351b90934317be1b9f9ea94a077621c6f35af`, is MIT and credits William Woodruff; the wheel's metadata states `License: MIT` and carries the same file. Its bundled CycloneDX SBOM states each statically linked Rust crate's terms, every one permissive or offering a permissive election. No zizmor source or executable is redistributed here. |
| Pyflakes | `MIT` | Actionlint checks inline Python workflow steps with Pyflakes from [the locked workflows group](tools/pyproject.toml). The reviewed **4.1.0** release's [LICENSE](https://github.com/PyCQA/pyflakes/blob/4.1.0/LICENSE), blob `e4d553ac98bb1637dc736edb48f1e4e2842d47c7` and SHA-256 `22c47569cc0aae531b372361366818af01c6fc2e314770584a7866c92b3a0463`, is MIT and credits Divmod, Inc. and Florent Xicluna. [The uv lock](tools/uv.lock) records the release wheel's hash. This tree redistributes no Pyflakes source or executable. |
| actionlint | `MIT` | Host CI checks workflow syntax, expressions and contexts. [actionlint.sh](tools/ci/actionlint.sh) downloads the official Linux release archive, verifies the SHA-256 it pins from the release's checksum file, and installs it under a versioned prefix. The reviewed **1.7.12** release's [LICENSE.txt](https://github.com/rhysd/actionlint/blob/v1.7.12/LICENSE.txt), blob `69292aedc9113498e83d72e48d38894f9a2a2eb6` and SHA-256 `03a26b06d224380a02bf100e05fff3b2dfc71b14d4e2fa685ec9963a87563c22`, is MIT and credits rhysd. No actionlint source or executable is redistributed here. |
| opam | `LGPL-2.1-only` with the upstream linking exception | [The client's owner](tools/vos/opam_client.py) fixes the reviewed release and each architecture's SHA-256. [Guest bootstrap](tools/ci/README.md) downloads that client checksum-verified and imports the project switch snapshots, and `run.py provision` holds a developer's client to it; `run.py provision --install-opam` installs the same checksum-verified client ahead of the distribution's where no client is on `PATH`, under the conditions `run.py provision` states. The reviewed 2.6.1 revision `75dcc63610a5b20551437683742a7c90836b7b5b` states its terms in [LICENSE](https://github.com/ocaml/opam/blob/75dcc63610a5b20551437683742a7c90836b7b5b/LICENSE). On 2026-10-19 the release's `.sig` for each reviewed Linux asset verified as a good signature by the opam dev team's key, primary fingerprint `92C5 26AE 50DF 3947 0EB2 911B ED4C F1CA 67CB AA92`, read from `https://opam.ocaml.org/opam-dev-pubkey.pgp` at SHA-256 `d6f2efcb9d76fb490db8dd955f5f87d18907cf1b5c286c6c47cb1c1363bf5cb7`; bootstrap itself checks only the reviewed hash. The client and installed switches stay in the build environment; this repository distributes neither. Guest bootstrap validates the archive and materialized metadata of the exact [repository revisions](tools/opam/README.md#rocq-dependency-refresh). The default repository's own COPYING applies CC0-1.0 and the Rocq release repository's released/LICENSE states MIT, copyright Inria 2014. Individual package sources and patches keep their own notices. |
| Z3 | `MIT` | Sail's solver, installed at the pin in [env.py](tools/vos/env.py). The reviewed [5.5.0 LICENSE.txt](https://github.com/Z3Prover/z3/blob/a73b5d76aeb833b3e5a7cc4be0d5d4a300994b6c/LICENSE.txt), SHA-256 `e617cad2ab9347e3129c2b171e87909332174e17961c5c3412d0799469111337` and read on 2026-12-13, states MIT and credits Microsoft; the released `z3-solver` wheel's own metadata states `License: MIT License` and carries no licence file. Guest bootstrap and `run.py provision` install only the wheels whose SHA-256 values [the solver's requirements](tools/z3-requirements.txt) record, never a build from source, into a private prefix; no solver source or binary is distributed here. |
| QuickChick | `MIT` | Gallina input generator in the qualified switch at release `2.2.1`. |
| rocq-simple-io | `MIT` | QuickChick's IO library in the qualified switch at release `1.12.0`. |
| coq-ext-lib | `BSD-2-Clause` | The library of definitions QuickChick and `rocq-simple-io` build on, in their switch, at released version **0.13.2**. |
| Rupicola, Bedrock2, and the Bedrock2 compiler | `MIT` | Gallina lowering: Rupicola **0.0.11**, Bedrock2 and its compiler **0.0.9**. [tools/bedrock2-lowering/](tools/bedrock2-lowering/) tracks the local sources, driver, output digest, and size; emitted C remains external. |
| coqutil | `MIT` | Bedrock2 dependency, version **0.0.7**. |
| riscv-coq | `BSD-3-Clause` | Bedrock2 compiler's target ISA specification, version **0.0.6**. |
| CompCert, in the oracle's switch | INRIA Non-Commercial License Agreement, with [licensed subsets](#compcert-and-secomp) | CertiRocq dependency, version **3.18** in [the CertiRocq snapshot](tools/opam/certirocq.lock). No tool here invokes this switch's compiler. |
| CertiRocq | `MIT`; CompCert's printer `plugin/static/camlrocq.ml` `GPL-2.0-or-later`, and its `cplugin/` copy and the six other printers `LGPL-2.1-or-later`, each also under the INRIA Non-Commercial License Agreement; two `theories/ExtractionVanilla/` files and `benchmarks/lib/Makefile` `LGPL-2.1-only`; `runtime/values.h` and `runtime/config.h` `LGPL-2.1-only WITH OCaml-LGPL-linking-exception`; `libraries/CpdtTactics.v` `CC-BY-NC-ND-3.0`; `benchmarks/lib/SqlQueries3.v` under no licence | Compiles Gallina to Wasm for [the host-side oracle](tools/wasm-oracle/README.md), version **0.9.1+9.1** in [the CertiRocq snapshot](tools/opam/certirocq.lock), its native `certirocqc` bootstrap included. The release archive is verified by opam under SHA-512 `9ef925f78e399c6d8a6bf8f78023157786eccc59ea4673c06a09317cb391310e95d29b8d47e0524d99b09753c7436fcf05954ec74c247dff959fc7193ea87d5f`: `LICENSE.md`, blob `33d6cb99c38a204a45ff78e7a60b30dc6247a69c`, is MIT and credits Abhishek Anand, Andrew Appel, Greg Morrisett, Zoe Paraskevopoulou, Randy Pollack, Olivier Savary Belanger, Matthieu Sozeau, Yannick Forster, Anvay Grover, Joomy Korkut, John Li and Matthew Weaver, 2018 to 2020, and covers every file that states no other terms. The printers and `CpdtTactics.v` are read in their own paragraphs below. `theories/ExtractionVanilla/VanillaExtrOCamlFloats.v` and `VanillaExtrOCamlInt63.v`, headed copyright INRIA, CNRS and contributors to the Coq Proof Assistant under the LGPL, are compiled and installed as `CertiRocq.extraction_vanilla`, and their extraction directives shape the OCaml the vanilla plugin is built from, a plugin the package builds and installs and no oracle run loads; the oracle's `certirocq_plugin.cmxs` is extracted through Stdlib's own directives. `runtime/values.h` and `runtime/config.h`, OCaml runtime headers copyright INRIA, are installed under `CertiRocq/Plugin/runtime/` and included by the runtime's C sources, among them `get_ordinal.c`, whose object both plugins link, and by the native bootstrap's C files. `benchmarks/lib/Makefile` is Rocq's generated makefile, headed copyright INRIA, CNRS and contributors under the LGPL. `benchmarks/lib/SqlQueries3.v`, from the DataCert Library, copyright 2016 Véronique Benzaken and Évelyne Contejean, says it "is NOT open-source, and is NOT licensed for redistribution" and grants permission "only to the CertiRocq project for the use of this program as a benchmark in measuring CertiRocq performance". No package target enters `benchmarks/`, whose `_CoqProject` does not list `SqlQueries3.v`, so neither file is built or installed; each build downloads and unpacks the archive carrying both, and the tracked tree copies nothing from it. No compiler, plugin, `.vo` or `.wasm` is distributed here. |
| MetaRocq | `MIT`; `utils/theories/bytestring.v` `LGPL-2.1-only` with BedRock Systems' exception for use over network, whose text the archive does not carry; `utils/theories/LibHypsNaming.v` the LGPL version 3, naming no later version; `utils/theories/MR_ExtrOCamlInt63.v` and `MR_ExtrOCamlNatInt.v` `LGPL-2.1-only`; `utils/theories/canonicaltries/CanonicalTries.v` `BSD-3-Clause` | CertiRocq's erasure and safe checker: nine packages at version **1.5.1+9.1** in [the CertiRocq snapshot](tools/opam/certirocq.lock), all built from one release archive, verified under opam's SHA-512 `d4040f296d30f54163fc55db3930c7dffb62cc3bc3857ff404ceed5a97721d8c86c2323c91ac164e12f83f71ff67ecf4979f3cebb97d4a25b587a54c48494fc2`. Its `LICENSE`, blob `8a259f02fecd62f7a3b32152d27acc60e1492464`, is MIT, credits Gregory Malecha, Abhishek Anand, Matthieu Sozeau, Simon Boulier, Nicolas Tabareau, Cyril Cohen, Danil Annenkov, Yannick Forster and Théo Winterhalter, 2014 to 2020, and covers every file that states no other terms. `bytestring.v`, copyright 2020 BedRock Systems, Inc., all rights reserved, states `SPDX-License-Identifier: LGPL-2.1 WITH BedRock Exception for use over network, see repository root for details`, while the archive's root carries only the MIT `LICENSE`; it is compiled and installed as `MetaRocq.Utils.bytestring`, and its extraction is packed into MetaRocq's `metarocq_template_plugin.cmxs` and CertiRocq's `certirocq_plugin.cmxs`, which every oracle run loads, and into the vanilla plugin. `LibHypsNaming.v`, Pierre Courtieu's hypothesis-naming tactics, "Distributed under the terms of the LGPL-v3 license", is compiled and installed, and MetaRocq's PCUIC theories require it. `MR_ExtrOCamlInt63.v`, headed copyright INRIA, CNRS and contributors to the Rocq Proof Assistant under the LGPL, is compiled and installed, and `MR_ExtrOCamlNatInt.v`, under the same header, is not built. `CanonicalTries.v`, by Andrew W. Appel and Xavier Leroy, copyright Andrew W. Appel and Inria, is compiled and installed. Nothing is distributed here. |
| WasmCert-Coq | `MIT`; `src/Parray/` `LGPL-2.1-only` | The WebAssembly semantics CertiRocq's Wasm backend is proved against, `coq-wasm` version **2.2.0** in [the CertiRocq snapshot](tools/opam/certirocq.lock), from the release archive opam verified by its SHA-256 `52396234b60ee7d02fe283b4bef32dbce9c682ab8bc97258fe0e2bb5ec5fc574`. `LICENSE.txt`, blob `54a37bcd41fdee72f0168279397dff700abea8c4`, is MIT and credits Martin Bodin, Philippa Gardner, Jean Pichon, Xiaojia Rao and Conrad Watt, 2019 to 2024; `src/Parray/LICENSE.LGPL`, Rocq's own LGPL text, blob `27950e8d20578abb2b348618feb28f0426638820`, covers the persistent-array OCaml sources in that directory. Only those four sources, headed copyright INRIA, CNRS and contributors under the LGPL and compiled with the package, state other terms. Nothing is distributed here. |
| Equations | `LGPL-2.1-only`; `doc/qsymbols.sty` `GPL-2.0-or-later` | CertiRocq's dependency, `rocq-equations` version **1.3.1+9.1** in [the CertiRocq snapshot](tools/opam/certirocq.lock), from the release archive opam verified by its SHA-512 `d44a039c8b57c7d4a2ba8163f826bcbe43d7b480da8dcd6277370941bedc21c5de3d63b2d1a7e2a51ec4c407afb5cb2b79470dc32efddbd20c30bc834fea50a1`, whose `LICENSE` is Rocq's LGPL text, blob `27950e8d20578abb2b348618feb28f0426638820`, as its opam metadata declares. Only documentation sources no package target builds state other terms: `doc/qsymbols.sty`, copyright 1994 Kristoffer H. Rose, under the GPL version 2 or later, and `doc/myplainnat.bst`, a BibTeX style copyright Patrick W. Daly, which states none. Nothing is distributed here. |
| The CertiRocq snapshot's Rocq libraries | coq-ext-lib `BSD-2-Clause`; Flocq `LGPL-3.0-or-later`, its build tool `tools/remake.cpp` `GPL-3.0-or-later`; Mathematical Components `CECILL-B`; Hierarchy Builder and parseque `MIT`; Rocq-Elpi `LGPL-2.1-or-later`; Rocq Stdlib `LGPL-2.1-only` | The Rocq libraries CertiRocq, CompCert and WasmCert-Coq require, as [the CertiRocq snapshot](tools/opam/certirocq.lock) fixes them. The verified release archives contain the following license instruments: coq-ext-lib `0.13.2` `LICENSE`, blob `3ac855e52eec1323cd2d311404683abd3176466d`, BSD-2-Clause, copyright 2013 Gregory M. Malecha; Flocq `4.2.2` `COPYING`, blob `65c5ca88a67c30becee01c5a8816d964b03862f9`, the LGPL text its metadata declares `LGPL-3.0-or-later`, by Sylvie Boldo and Guillaume Melquiond; Mathematical Components `2.4.0`, installed as `rocq-mathcomp-ssreflect` and its `coq-mathcomp-ssreflect` compatibility package, `CeCILL-B`, blob `fe29f5c9ac64edba531209330d4ab9dcc6bc5920`, which `etc/NOTICE` applies to its Microsoft Corporation and Inria copyright; Hierarchy Builder `1.10.3` `LICENSE`, blob `969d061e8ba2e38d69391910b1ef0d4869ff18d1`, MIT, its `AUTHORS.md` crediting Cyril Cohen, Pierre Roux, Kazuhiko Sakaguchi and Enrico Tassi, 2020; Rocq-Elpi `3.5.1` `LICENSE`, blob `19e307187ac8b9abc086be686dc81b0f09523ef1`, the LGPL text its metadata declares `LGPL-2.1-or-later`; parseque `0.2.2` `LICENSE`, blob `a746dcacf52937a09c3999fc8bfeb152015bfeca`, MIT, copyright 2017 G. Allais; and Rocq Stdlib `9.0.0`, installed as `rocq-stdlib` and its `coq-stdlib` compatibility package, Rocq's LGPL text, blob `27950e8d20578abb2b348618feb28f0426638820`. Of the files the packages build, run or install, only Flocq's `tools/remake.cpp`, Guillaume Melquiond's Remake, states other terms, the GPL version 3 or later: Flocq's `configure` compiles it into the `remake` that builds and installs Flocq, and it is not installed. Mathematical Components' `algebra/interval_inference.v`, `CeCILL-C`, and Stdlib's `doc/` and `dev/` files under MIT and BSD terms are not built, since the snapshot builds Mathematical Components' `ssreflect/` alone and Stdlib's build enters `theories/` alone. Rocq's compatibility packages coq-core `9.1.1` and coqide-server `9.1.1` come from the archive the Rocq prover's row reads, while coq `9.1.1` and `coq-stdlib` are metadata packages whose opam files name no archive. Nothing is distributed here. |
| The CertiRocq snapshot's OCaml libraries and tools | `MIT`, `ISC` or `BSD-3-Clause`; elpi `LGPL-2.1-or-later`; re `LGPL-2.1-or-later WITH OCaml-LGPL-linking-exception`; camlp-streams and stdlib-shims `LGPL-2.1-only WITH OCaml-LGPL-linking-exception`; ocamlbuild `LGPL-2.0-or-later WITH OCaml-LGPL-linking-exception`; wasm `Apache-2.0`; within what they build, ppxlib's `astlib/` and `ast/` and elpi's `ptmap.ml` `LGPL-2.1-only WITH OCaml-LGPL-linking-exception`, base's `map.ml`, `set.ml` and `random.mli` `Apache-2.0`, two elpi modules `LGPL-2.0-only`, re's `str.ml` the Library GPL with a linking exception, linenoise's C sources `BSD-2-Clause`, mdx's `vendor/odoc-parser/` `ISC`, ocamlbuild's manual-page header `QPL-1.0` and yojson's `mucppo.ml` `CC0-1.0` | What [the CertiRocq snapshot's](tools/opam/certirocq.lock) packages build with or link into their plugins and executables. The verified release archives contain the following license instruments. MIT: ocamlfind `1.9.8` `LICENSE`, blob `5d2bcbe3fc7d4ae3eb4b2c82893de962d6907fd2`, copyright 1999 Gerd Stolpmann; csexp `1.5.2` and dune-configurator `3.23.1`, each dune's `LICENSE.md`, blob `06829595d1f3dc0433b2d5562b264ffb780d2197`; ppx_deriving `6.0.3` `LICENSE.txt`, blob `de1fd29e9bbc307474a221aabd1e0402d2e2afc2`, copyright 2014 to 2016 whitequark; ppxlib `0.35.0` `LICENSE.md`, blob `b96242c18c2000871edad8d45c60e62cd71802da`; and Jane Street's base `v0.16.5` and stdio `v0.16.0`, each `LICENSE.md` blob `8002922f859648f9c8ee0baa8c8da07674221b3b`, sexplib0 `v0.16.0`, blob `8c3a411b9f726a972e12440048392b7f07ae7934`, ppx_optcomp `v0.16.0`, blob `e74598f14d4c54668bf3e88e399cabd9ef712899`, and ocaml-compiler-libs `v0.12.4`, blob `9fb91ae2591d9cf7db6362e6af6a9d3a29c44925`. ISC: astring `0.8.5`, blob `f0feec0de939fe575d74d957cfdebfd4e3b7b577`, fmt `0.11.0`, blob `52fe16df4b85758287eb58541a2db2f5fb639a7b`, logs `0.10.0`, blob `469ab50d592457f7bc3b2ebbb555be92826dba74`, and cmdliner `2.1.1`, blob `c4cd256d5c6577c192948c7ca79ad5dd23f73d36`, each `LICENSE.md` crediting its programmers; topkg `1.1.1`, blob `1ccbd7214396c14bf70f0dc6d6bba5d6563409d5`, copyright 2016 Daniel C. Bünzli; mdx `2.7.0`, blob `d9fbd61e30fdf2a7d9ac9c9b93519fa240fdb642`, copyright 2018 Thomas Gazagnaire; and ocaml-version `4.1.4`, blob `152b3ebb0324e80c30c831899a4562d2097ab37f`. BSD-3-Clause: atd, atdgen, atdgen-runtime and atdts `4.2.0`, one archive's `LICENSE.md`, blob `af2619edcc58dad8d5704857ac24746a952239ef`, copyright 2010 MyLife and other contributors; biniou `1.2.2`, blob `152fad5f00c07ba4c5717e344908e314298ee528`, easy-format `1.3.4`, blob `53115474d99302cd6c11a79f0a7c980da3f44523`, cppo `1.8.0`, blob `c701b0ba3c08344032381dd9822116e3851102ea`, and yojson `3.0.0`, blob `d69444a309af1781d3381ebda4a50b91d95be122`, each crediting Martin Jambon; result `1.5`, blob `42d16a99029c465cb1ff77d48453ee8018a81d09`, Jane Street; ppx_derivers `1.2.1`, blob `ce0100a52e4b3bafb27a7076450c8f3b8a52ae90`, Jérémie Dimino; and linenoise `1.5.1`, whose archive carries no licence file, its opam metadata declaring `BSD-3-clause` and its README calling it BSD licensed. LGPL: elpi `3.7.3` `LICENSE`, blob `dbb80566d72b700dc60d7143e737a416cb50d069`, its `AUTHORS.md` crediting its authors from 2014; re `1.14.0` `LICENSE.md`, blob `e02bf8af15b5f718f6a536b2ad68251d4ff90ea3`; camlp-streams `5.0.1` `LICENSE`, blob `ea4ed156258d6175bfc4a3e23bcf78d76b4bba0e`, copyright INRIA; stdlib-shims `0.3.0`, OCaml's own `LICENSE`, blob `3666ebe155665210b1d8478e788aa3f3e327d39e`; and ocamlbuild `0.16.1` `LICENSE`, blob `7a3f7bfae6065b28ee8d1f05e4920ea4ccc2fae0`. Apache-2.0: wasm `2.0.2`, the WebAssembly reference interpreter WasmCert-Coq builds on, from a `WebAssembly/spec` archive whose root `LICENSE`, blob `de2cac6927a57f41f7096c1ef8989d3b882429c9`, puts `interpreter/` and `test/` under the Apache License that `interpreter/LICENSE`, blob `8f71f43fee3f78649d238238cbde51e6d7055c82`, carries, `document/` under the W3C Software and Document licence and `papers/` under `CC-BY-4.0`. The files the packages build, run or install that state terms other than their package's are these. ppxlib's `astlib/` and `ast/`, 21 files from OCaml Migrate Parsetree and the OCaml compiler, copyright INRIA, are under the LGPL with the special exception on linking. base's `src/map.ml`, `src/set.ml` and `src/random.mli`, copyright 1996 INRIA, are under the Apache License and point to a `THIRD-PARTY.txt` the archive does not carry. elpi's `src/runtime/ptmap.ml` and `.mli`, Jean-Christophe Filliâtre's Patricia-tree maps, are under the LGPL with the special exception on linking, and two modules inside files elpi heads with its own LGPL are under the Library GPL version 2: the `Trie` of `src/runtime/discrimination_tree.ml`, copyright 2000 Jean-Christophe Filliâtre, and the `Array` of `src/runtime/bl.ml`, taken from OCaml-bazaar. re's `lib/str.ml` and `.mli`, copyright 1996 INRIA, state the GNU Library General Public License with a linking exception and no version. linenoise's `src/linenoise_src.c` and `.h`, copyright Salvatore Sanfilippo and Pieter Noordhuis, carry the two-clause BSD text. mdx compiles its `vendor/odoc-parser/`, whose own ISC `LICENSE` credits Thomas Refis, Leo White and David Sheets. ocamlbuild's `man/ocamlbuild.header.1`, copyright 2007 INRIA under the Q Public License, heads the `ocamlbuild.1` manual page the package installs. yojson compiles and runs `lib/mucppo/mucppo.ml`, copyright Marek Kubica and released under CC0, to preprocess its sources. Files no package target builds state other terms too: some of astring's and logs' test programs are in the public domain, and cmdliner's test examples and blueprints are `CC0-1.0`; ocamlbuild's `test/` scripts are under the Q Public License and its `manual/` is `CC0-1.0`; ocamlfind's `findlib-ppc.patch` and `tools/make-package-macosx` are under the Q Public License; and in the WebAssembly spec archive, of which wasm builds `interpreter/` alone, `test/harness/` and `test/js-api/` carry the W3C's test-suite and BSD terms, V8's BSD terms and, in `testharnessreport.js`, `MPL-2.0`, and `document/util/htmldiff.pl` is MIT. The four `conf-` packages probe the system, and `ocaml`, `ocaml-config`, `ocaml-options-vanilla` and the three `base-` packages package the compiler the OCaml compiler row reads; their opam metadata names no archive, so none carries source. Nothing is redistributed here. |
| `ccache` | `GPL-3.0-or-later` | Build accelerator. |
| llama.cpp and `llama-bench` | `MIT`, with dependency terms below | External benchmark for [the inference-demand report](docs/performance/inference-demand.md), commit `427291b5`, build tag **b10816**. No gitlink, distributed artifact, or admitted runtime. |
| uv | `MIT OR Apache-2.0`, at the recipient's option | Resolves [tools/uv.lock](tools/uv.lock) and runs every `run.py` command's Python environment; `tool.uv.required-version` in [tools/pyproject.toml](tools/pyproject.toml) fixes the release. The reviewed `0.14.0` tag's `LICENSE-MIT`, blob `7d8f45f7d4f2197af775bb33ffd89d2766b6f81d`, and `LICENSE-APACHE`, blob `261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64`, carry the two offers, copyright 2025-2026 Astral Software Inc. and 2026 OpenAI. No uv source or executable is redistributed here. |
| ruff | `MIT` | Checks the tools in the `typecheck` gate, at the release the `dev` group of [tools/pyproject.toml](tools/pyproject.toml) pins. The reviewed `0.17.8` tag's `LICENSE`, blob `427ef947ba1c43f50828d4421f6a84c565c8402a`, is MIT, copyright 2022 Charles Marsh, 2025–2026 Astral Software Inc. and 2026 OpenAI, followed by the MIT notices of the projects parts of it derive from. No ruff source or executable is redistributed here. |
| ty | `MIT`; embedded typeshed stubs `Apache-2.0` with MIT parts | Type-checks the tools in the same gate, at the `dev` group's pin. The reviewed `1.5.0` tag of `astral-sh/ty` has an MIT `LICENSE`, blob `014835144877ea9c926d027ece3e1a26290cf481`, copyright 2025 Astral Software Inc. The binary embeds typeshed's stubs from that tag's `ruff` submodule at `650cd513`, whose `crates/ty_vendored/vendor/typeshed/LICENSE`, blob `13264487581f82433dadf18a99613a7d215fd448`, is Apache-2.0 with MIT-licensed parts. No ty source or executable is redistributed here. |
| CPython 3.15.3 | `PSF-2.0`, with the historical terms its `LICENSE` carries | The Python tools use the release pinned by [the manifest](tools/pyproject.toml), with `actions/setup-python` providing it in CI. The reviewed `v3.15.3` tag's [LICENSE](https://github.com/python/cpython/blob/v3.15.3/LICENSE), blob `20cf39097c68baa17cc566b64e76d34ebf034044`, applies the PSF License Version 2 and includes the historical BeOpen, CNRI and CWI agreements. Documentation code is also available under `0BSD`, and incorporated software carries its own terms. No interpreter or library is redistributed here. |
| jsonschema, with `attrs`, `referencing`, `rpds-py` and `jsonschema-specifications` | `MIT` | The JSON Schema compatibility fallback and independent validation oracle use this dependency closure, including the directly declared referencing package for offline references. [tools/uv.lock](tools/uv.lock) fixes the releases. The jsonschema `v4.26.0` `COPYING` (blob `af9cfbdb134f42e5205ecbad597421d778826481`) credits Julian Berman, 2013. The attrs `26.1.0` `LICENSE` (blob `2bd6453d255e19b973f19b128596a8b6dd65b2c3`) credits Hynek Schlawack and the attrs contributors, 2015. The referencing `v0.37.0` and jsonschema-specifications `v2025.9.1` `COPYING` files (both blob `a9f853e43069b8e3f8a156a4af2b1198a004230d`) credit Julian Berman, 2022. The rpds-py `v2026.12.2` `LICENSE` credits Julian Berman, 2023. The tag and both ARM64 and x86-64 glibc Linux wheels carry blob `119a1f205aa85f584e0dbc04d7b34deaebe9199d`. Windows wheels for the same architectures use CRLF (blob `9a3970a75793bcf642507d42ffafaf2986e84075`). No package source is redistributed here. |
| jsonschema-rs | `MIT` | Direct host runtime dependency in [tools/pyproject.toml](tools/pyproject.toml), whose prebuilt `cp310-abi3` wheels [tools/uv.lock](tools/uv.lock) fixes by hash for compiled host validation, offline Draft 7 release checks and native Sail census replay. The reviewed `python-v0.68.0` release commit `3694fa1551a1a4cf0a4e9b56487dc239e4efdf23` carries [LICENSE](https://github.com/Stranger6667/jsonschema/blob/3694fa1551a1a4cf0a4e9b56487dc239e4efdf23/LICENSE), blob `20c070f6401feda6f47be1b158f4f5a4a9d14062` and SHA-256 `117829c3ca21efb132d81a44b55363d395ab8eea18526873bc828da4c0e5f038`, granting MIT, copyright 2020-2026 Dmitry Dygalo. The reviewed Windows and glibc Linux wheels for ARM64 and x86-64 each declare `License :: OSI Approved :: MIT License`, and each bundled `jsonschema-py.cyclonedx.json` lists permissive terms for the Rust dependencies. No jsonschema-rs source or compiled wheel is redistributed here. |
| Hypothesis and Sorted Containers | `MPL-2.0` and `Apache-2.0` respectively | Hypothesis `6.179.0` generates and shrinks host test examples. The [development group](tools/pyproject.toml) and [lock](tools/uv.lock) keep it and its dependency Sorted Containers `2.4.0` outside shipped artifacts. The reviewed CPython 3.15 Windows and glibc Linux wheels for ARM64 and x86-64 carry the same Hypothesis `LICENSE.txt` (SHA-256 `ac89037bac63550644dce8cf32c6765e5fab9dc1a1ce94b89f8a805f341a6750`), crediting David R. MacIver under MPL 2.0 with separately noted exceptions. The wheels include native dependency SBOMs and separate frontend notices. The Sorted Containers wheel's `LICENSE` (SHA-256 `1db7cae7fce6452e2e608e401a0f953e0133e4c2d75db69fb8ae851d2086f5b6`) credits Grant Jenks under Apache 2.0. Neither package is redistributed here. |
| ruamel.yaml and filelock | `MIT` | Direct host runtime dependencies in [tools/pyproject.toml](tools/pyproject.toml), whose wheels [tools/uv.lock](tools/uv.lock) fixes. ruamel.yaml `0.19.1` composes workflow and hook YAML as source nodes in pure Python without constructing objects; its wheel's `LICENSE`, blob `c781ecbf698a18bdff8b2687661e6437aaeb2c47` and SHA-256 `3e7632bb0dc1150f15f8161f5eec48dec8a99aaa1dfc9e8f63c02931e0fba7f8`, grants MIT, copyright 2014-2026 Anthon van der Neut, Ruamel bvba. filelock `4.7.0` serializes Lychee and rumdl cache installation with operating-system locks; its `LICENSE`, blob `291919c0b6f41d014767f6c877af9f7595fcff99`, grants MIT, copyright 2025 Bernát Gábor and contributors. Neither package is redistributed here. |
| pre-commit-hooks | `MIT` | Six of the model's hooks: trailing whitespace, final newlines, YAML syntax, added large files and the two shebang checks. [model/.pre-commit-config.yaml](model/.pre-commit-config.yaml) pins each hook repository by commit. The reviewed `v6.0.0` revision `3e8a8703264a2f4a69428a0aa4dcb512790b2c8c` has `LICENSE`, blob `4a071fc533d4fd07dbe81e1e8f0f0998b17220be`, crediting the pre-commit dev team, Anthony Sottile and Ken Struys, copyright 2014. prek executes all six hooks in-process on its built-in Rust fast path without creating a Python hook environment or installing `ruamel.yaml`. No hook source is redistributed here. |
| clang-format | `Apache-2.0 WITH LLVM-exception` | The model's C and C++ formatter reads the upstream `.clang-format`. The [locked model group](tools/uv.lock) installs the reviewed `clang-format` `23.1.8` wheel directly. The wheel's metadata declares the Apache License and carries its LLVM exception and legacy NCSA notices in `LICENSE.md`, SHA-256 `73ba74dfaa520b49a401b5d21459a8523a146f3b7518a833eea5efa85130bf68`, beside the packaging's `COPYING.md`, SHA-256 `272ff22ee13e20e82c16b0d2c03bcefbc00800e3f09ae03bce52e2a367ddfaa1`, crediting Dominic Kempf, Heidelberg University and contributors, 2021; the executable is LLVM's. No hook source or executable is redistributed here. |
| Oxfmt | `MIT` | The [shared model runner](tools/ci/model_hooks.py) verifies the Linux x86-64 and aarch64 release archives and executables for [Oxfmt `0.85.0`](https://github.com/oxc-project/oxc/releases/tag/oxfmt_v0.85.0). The reviewed [LICENSE](https://github.com/oxc-project/oxc/blob/986827e17eb0e6e16d42c7a26da177e85f7f8f6c/LICENSE), blob `444bffc00e5190817c0092e5e6fde787102977d2`, SHA-256 `95ced5ecf1133fbf41d409b5555c86c344f83f3b019926057ddbc07cfdcc27b3`, credits VoidZero Inc. and contributors and Boshen. The binaries format model Markdown, YAML and commented JSON during development. No executable or source is redistributed here. |
| prettier | `MIT`; bundled code under the terms its notices list | The [manual comparison](tools/ci/model_hook_comparison.py) uses the SHA-256-pinned `prettier` `3.10.3` archive with the reviewed Node runtime. That package declares MIT. Its `LICENSE`, SHA-256 `b0f2417199889f1c0d28ec4e0244eacf1a15de5819d61f641dd7d8f45153ac9c`, credits James Long and contributors, and its `THIRD-PARTY-NOTICES.md`, SHA-256 `5321c18612f8d72985609157ad87017df9d344619cb284126611b50a371046f9`, puts the bundled code under MIT, ISC, BSD-3-Clause, Apache-2.0, BSD-2-Clause and BlueOak-1.0.0 terms. No code is redistributed here. |
| typos | `MIT OR Apache-2.0` | The model's advisory source-code spell checker, reading [model/.typos.toml](model/.typos.toml). The reviewed `v1.53.0` revision `530a344fe896d73d3051f14d9985d10463c95fba` of `crate-ci/typos` has [LICENSE-MIT](https://github.com/crate-ci/typos/blob/530a344fe896d73d3051f14d9985d10463c95fba/LICENSE-MIT), blob `a2d01088b6ce55e837a6d193943580f978fb2d2e` and SHA-256 `6efb0476a1cc085077ed49357026d8c173bf33017278ef440f222fb9cbcb66e6`, copyright individual contributors, and [LICENSE-APACHE](https://github.com/crate-ci/typos/blob/530a344fe896d73d3051f14d9985d10463c95fba/LICENSE-APACHE), blob `6aa81fe0175d388df89cf5c127af4b0f44ea55cb` and SHA-256 `249fdb6694467dd615b259f7ddde07be3f8ae5a72cecebb0e24f6629af4215fe`, read on 2026-12-13. The [locked model group](tools/uv.lock) installs the wheel directly. Its bundled CycloneDX SBOM states each statically linked Rust crate's terms, every one permissive or offering a permissive election. No hook source or executable is redistributed here. |
| Rocq prover: `rocq-core`, `rocq-runtime` and `rocqchk` | `LGPL-2.1-only`; the reference manual's material is under the Open Publication License | Compiles and rechecks every proof. [The opam guide](tools/opam/README.md) records the editions: 9.3.1 in the proof, QuickChick and contained compiler switches, 9.2.1 in the lowering switch, and 9.1.1 in the CertiRocq oracle switch. `LICENSE`, blob `27950e8d20578abb2b348618feb28f0426638820`, SHA-256 `d4594b82f4d50840df6a7e9d14132a8c0a3cc05d0ac46d15310a264a1f75447e`, the LGPL version 2.1 text, and `CREDITS`, blob `4f1071612d5b8de3099fa65487da6df223ee2854`, which puts all files but the reference manual's material under that license, are byte-identical at the `V9.3.1`, `V9.2.1` and `V9.1.1` tags; every one of those switches installs that `LICENSE`, and opam metadata declares `LGPL-2.1-only`. Neither the prover nor a compiled proof object is distributed here; distributing either needs the LGPL review Stdlib's paragraph above describes. |
| OCaml compiler | `LGPL-2.1` with the OCaml static-linking exception | Builds every switch: 5.4.1 in the Sail, proof, QuickChick and lowering snapshots and 4.14.4 in the CertiRocq oracle switch and 4.14.5 in the contained compiler switch. `LICENSE`, blob `3666ebe155665210b1d8478e788aa3f3e327d39e`, SHA-256 `65f47d3bf5a921011ac7fa30f23d54f9dffbe7683921eeb116d5ce8dc26ff0c1`, is byte-identical at tags `5.4.1`, `4.14.5` and `4.14.4`. The contained compiler uses the opam archive with SHA-256 `608c30e5b97fc4568741db8e5e674a5a081ef08a3c4d17172deb1dc6c8825037`. The license installed by each switch puts the files marked "Copyright INRIA" under LGPL version 2.1, with an exception permitting a linked executable under terms of the linker's choice; source headers name version 2.1, and opam metadata declares `LGPL-2.1-or-later WITH OCaml-LGPL-linking-exception`. The [Q39 license receipt](docs/implementation/evidence/q39-20261010-license-readings.json) binds the selected archive instruments. No compiler, runtime or executable built with it is distributed here. |
| dune | `MIT` | Builds the OCaml and Rocq packages the switches install, 3.25.0 in the Sail, proof, replay and contained compiler snapshots and the earlier reviewed release in the remaining switches. `LICENSE.md`, blob `06829595d1f3dc0433b2d5562b264ffb780d2197`, copyright 2016 Jane Street Group, LLC, is byte-identical at the `3.25.0` and `3.23.1` tags. Nothing is redistributed here. |
| Zarith | `LGPL-2.0-only WITH OCaml-LGPL-linking-exception` | Arbitrary-precision integers for Sail and Rocq, 1.14 in every switch. The `release-1.14` tag's `LICENSE`, blob `604c2ba6906ab51585fc13b6f633b529bc01fb92`, puts the library under the GNU Library General Public License version 2 with the same static-linking exception, as its opam metadata declares; it links [GMP](#gmp-linked-into-the-golden-emulator). Nothing is redistributed here. |
| Menhir | Generator `GPL-2.0-only`; `MenhirLib`, `MenhirSdk`, `MenhirCST` and `MenhirGLR` `LGPL-2.0-only WITH OCaml-LGPL-linking-exception` | Parser generator installed in the Sail, QuickChick, CertiRocq and contained compiler snapshots at 20260209, each installing all five packages. The `LICENSE` that release installs, SHA-256 `9c97527b92b577647880abd2a5eaf5bf0f3b3df1bd09d9f93fc4e103eb1d30d5`, puts the generator under GPL version 2, its runtime libraries and SDK under the Library General Public License version 2 with the static-linking exception, and its separately packaged Rocq library `coq-menhirlib`, which the CertiRocq snapshot installs for CompCert, as the private Q35e `vst2` qualification switch does ([its record](tools/opam/c-refinement-qualification-switches.md)), under `LGPL-3.0-or-later`. Q39 builds the contained compiler's parser from that release and reads its vendored Rocq runtime terms in the [license receipt](docs/implementation/evidence/q39-20261010-license-readings.json); the source and compiled parser stay contained. The generator and generated parser sources remain outside the tracked tree. The earlier HoldFast pilot used this release. The [current pilot record](#used-by-the-build-not-conveyed) identifies its fork and containment. The 20260209 source archive was re-read on 2026-10-31: its `LICENSE` has the SHA-256 above and its archive has the [opam-recorded SHA-512](https://opam.ocaml.org/packages/menhir/menhir.20260209/) `aafad186f328ae8dd4cc69af0f30c1a0b208cf5148a7a94c150099be03838503c5ec12918de26cd7f794b5a72f114bc1bae8d81058bd0ea10372a3b06818687e`. GPL section 0 conditions coverage of output on whether it constitutes a work based on the program; this reading grants no blanket licence to generated artifacts. Distribution of generated sources, binaries or a compiler bootstrap closure needs separate terms qualification. |
| Sail compiler and its C runtime | `BSD-2-Clause`; `lib/cJSON.c` and `lib/cJSON.h` are `MIT` | The model's acceptance compiler, 0.20.3 in [the Sail snapshot](tools/opam/sail.lock), translates the curated model, and `model/sail_runtime/` compiles the release's `lib/` C runtime into `sail_riscv_sim` beside [GMP](#gmp-linked-into-the-golden-emulator). The tag's [LICENSE](https://github.com/rems-project/sail/blob/3df54034910b31a1e00d948ee965b2e9603d68e0/LICENSE), SHA-256 `cc5133e58dd523cb772ac7b2c3047845b54667fe856165aef651f059ca51b2fe` and installed by the switch, applies BSD-2-Clause outside the exceptions `THIRD_PARTY_FILES.md`, blob `1ea68db8d98a171ec3b126c1376524ba8692a006`, lists. The compiled runtime files carry Sail's BSD-2-Clause header except the two cJSON files, MIT, copyright 2009-2017 Dave Gamble and cJSON contributors, with `lib/CJSON_LICENSE`. Model snapshot artifacts convey the compiled runtime with its BSD-2-Clause and cJSON MIT notices beside the GMP and system-runtime notices. No Sail compiler binary or source tree is conveyed. |
| Sail runtime qualification | `BSD-2-Clause` with the same cJSON `MIT` exception | The [hosted comparison](tools/ci/README.md#sail-runtime-qualification) builds upstream runtime tests and the emulator dump consumer. The [model comparison](tools/ci/README.md#hosted-model-snapshots) also builds an isolated simulator against the candidate. The [base](https://github.com/rems-project/sail/blob/8857cacf492c71b537e879a862ab5b62ba4abf81/LICENSE) and [candidate](https://github.com/rems-project/sail/blob/75116a2423ad5ea8eba121fb859ac672ac0722c5/LICENSE) carry the release's `LICENSE`, `THIRD_PARTY_FILES.md` and `lib/CJSON_LICENSE` unchanged. The evidence artifact retains source archives with their notices and any supplied patch. The repository and model snapshots include no candidate source or binary. |
| Markdown validation libraries | `MIT` | The host parses CommonMark with `markdown-it-py` `4.4.0` and `mdurl` `0.1.2`. [The lockfile](tools/uv.lock) records the reviewed wheel hashes. The MIT notices in `markdown-it-py` are `LICENSE` (SHA-256 `4a2260d6e2cd0f5a151a1e86dbfe7d3ed552b1e2beabf9941c1ba5c49cbce484`) and `LICENSE.markdown-it` (SHA-256 `792c48c5a849a15fdf9e37e8bcf9e6d1dd13b32b46c642a748a0a46a9919d473`). The `mdurl` wheel carries `LICENSE` (SHA-256 `7c605df6e28667a9603118e98274f64a49ce3eed0d26fccce9534a345e0ef955`). No source, wheel or compiled library is conveyed here. |
| rumdl | `MIT` | Pinned Markdown table syntax validation (`MD055` and `MD056`) at `0.5.0`. The release commit `7e40e5dabfc90d937bedcbe71a6958399c35779f` carries [LICENSE](https://github.com/rvben/rumdl/blob/7e40e5dabfc90d937bedcbe71a6958399c35779f/LICENSE), blob `44201427072c79d3676ef3ab0063e7b56ca7376b`, SHA-256 `8b282c0b4d86c2e0d12f38998b0054b6f793afaffa2eba42628aa94a322779b8`, read on 2026-12-31 and crediting Ruben J. Jongejan and Titus Wormer. The adapter verifies archive and executable hashes in the managed tool environment. No source or executable is conveyed here. |
| Lychee | `MIT OR Apache-2.0` | Pinned offline local-link and fragment validation at `0.25.0`. The release commit `b11605dbfbbf36c665822b03e454b6ddb46b6cf0` carries [LICENSE-MIT](https://github.com/lycheeverse/lychee/blob/b11605dbfbbf36c665822b03e454b6ddb46b6cf0/LICENSE-MIT), SHA-256 `7175e5dd1db3111bbab4e5bafcab2544780452bb6ca8f347b0187446498630d1`, and [LICENSE-APACHE](https://github.com/lycheeverse/lychee/blob/b11605dbfbbf36c665822b03e454b6ddb46b6cf0/LICENSE-APACHE), SHA-256 `992df51ac0d6b07c1d7cb310dbeb60ed72b03a6a937779b273f82bdb6a757f6f`, read on 2026-12-31. The adapter verifies archive and executable hashes in the managed tool environment. No source or executable is conveyed here. |
| ShellCheck | GNU General Public License version 3 | Standalone Host CI analyzer for shell entry points and actionlint's workflow script checks. The official `v0.12.0` release at commit `5e068a5700cfc7e21db525029ec393626d36fbd4` carries [LICENSE](https://github.com/koalaman/shellcheck/blob/5e068a5700cfc7e21db525029ec393626d36fbd4/LICENSE), SHA-256 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`, and its Cabal metadata declares `GPL-3`. The pinned archive and executable are verified by [the CI installer](tools/ci/shellcheck.py); the executable is used on hosted runners. |
| std++ | `BSD-3-Clause` | 1.13.0 remains in the [historical snapshot](tools/opam/rocq.lock) for receipt replay. The source notice is recorded in the Sail Rocq support paragraph. The [default proof gate](tools/opam/proof-gate.lock) installs the tracked proof closure. |
| astral-sh/setup-uv | `MIT` | Host and guest CI, the boot signature target campaign and the instrument switch route download and run the action to install uv and cache its downloads; the campaign and the route read Guest CI's cache and save none. The reviewed v10.4.2 revision `36300bab3f61b84e19f32b6bd26b7897f3c7e951` has an [MIT LICENSE](https://github.com/astral-sh/setup-uv/blob/36300bab3f61b84e19f32b6bd26b7897f3c7e951/LICENSE), read on 2026-12-13 and crediting Kevin Stillhammer. This release respects the configured mirror when selecting the version manifest. No action source or bundled dependency is redistributed here. |
| actions/checkout | `MIT` | Host and guest CI, the boot signature target campaign and the instrument switch route fetch the checkout. The reviewed v7.0.1 revision `3d3c42e5aac5ba805825da76410c181273ba90b1` has an [MIT LICENSE](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/LICENSE), crediting GitHub and contributors. No action source or bundled dependency is redistributed here. |
| actions/setup-python | `MIT` | Host and guest CI, the boot signature target campaign and the instrument switch route install the Python interpreter. The reviewed v7.1.0 revision `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` has an [MIT LICENSE](https://github.com/actions/setup-python/blob/6d4fd22b20465ccc0f7354476588e8df7c9ca0e0/LICENSE), crediting GitHub and contributors. No action source or bundled dependency is redistributed here. |
| actions/upload-artifact | `MIT` | Guest CI, the boot signature target campaign and the instrument switch route retain logs and receipts, the route also its build's switch export, a text lock. The reviewed v7.0.2 revision `cf430e030ddbb5b0abf93d22962f4752f3646cd9` has an [MIT LICENSE](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/LICENSE), crediting GitHub and contributors. Neither action code nor compiled third-party tools are uploaded as project evidence. |
| actions/download-artifact | `MIT` | The boot signature target campaign collects its interface receipts from the same run before joining them, and the instrument switch route collects its build's export and its jobs' receipts from the same run. The reviewed v8.0.2 revision `9000827ccba6bdab643e8b6fd33ac0654aef8333` has an [MIT LICENSE](https://github.com/actions/download-artifact/blob/9000827ccba6bdab643e8b6fd33ac0654aef8333/LICENSE), crediting GitHub and contributors. No action source or bundled dependency is redistributed here. |
| actions/cache | `MIT` | Guest CI caches source downloads, installed toolchains, validated proof candidates and the model lane's Sail memo and compiler cache through the same revision's restore and save actions. The boot signature target campaign only restores the model lane's toolchains and memo. The reviewed v6.1.0 revision `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` has an [MIT LICENSE](https://github.com/actions/cache/blob/55cc8345863c7cc4c66a329aec7e433d2d1c52a9/LICENSE), crediting GitHub and contributors. No action source or bundled dependency is redistributed here. |

**Verilator is pinned to the reviewed release in the table above.** [The RTL command](tools/vos/cli/rtl.py) owns the enforced pin; `run.py rtl install` installs it from a release archive verified against a recorded SHA-256. It uses a versioned project prefix and leaves the distribution executable installed. The RTL tools reject other versions. Inventory measurements use this release's JSON output and expanded instance counts; earlier XML counts are not interchangeable. This repository distributes neither Verilator nor a binary built from it, and the recorded review does not apply its license to the inspected RTL or reported netlist.

**Each GitHub Action runs at the revision its row reviewed.** Every workflow `uses:` line names the action's full commit with its release in a comment: a floating tag, or a release tag outside GitHub's immutable releases, can move under a reviewed row, and a full commit cannot. K-118 compares each reference with its structured action review and generates the row and licence URL from that identity. It also holds workflow analyzer rows to the locks or scripts that install them. A new action or release needs its license read and its reviewed identity declared before a workflow runs it.

**QuickChick.** Provisioning imports the [qualified QuickChick snapshot](tools/opam/quickchick.lock) from its passing hosted run. The [opam guide](tools/opam/README.md#rocq-dependency-refresh) records the qualification criteria. The verified QuickChick and `rocq-simple-io` releases contain the same MIT licences as the original source pins. Released `coq-ext-lib` 0.13.2's licence was read on 2026-10-06. QuickChick's `LICENSE`, blob `5d159d5fc2fee360ec9381bc8dcef0e8f4c94ae7` and SHA-256 `6010f188d0030246256c850749c34754b1014a5171316173258530d515965031`, is the MIT License and credits Maxime Dénès, Catalin Hritcu, Leonidas Lampropoulos and Zoe Paraskevopoulou, copyright 2014. `rocq-simple-io`'s `LICENSE`, blob `931983b2d74323c26bd1f38f8f6ee376923ff794` and SHA-256 `1b4f292e1d0dd5bc383a146f9234f382f8bf7533b56d26af0ed37046d07fd69d`, is the MIT grant, copyright 2018-2022 Li-yao Xia and Yishuai Li. `coq-ext-lib`'s [0.13.2 LICENSE](https://github.com/rocq-community/coq-ext-lib/blob/dd32f1c56f41d699ed2ffd4193a876c87fc44926/LICENSE), blob `3ac855e52eec1323cd2d311404683abd3176466d` and SHA-256 `0b29ddb1e8bcd044cc74aaa8f6de8502f687013ebbc9a7dc788d1c726fb9e5c6`, is the BSD 2-Clause License, copyright 2013 Gregory M. Malecha. The opam metadata at each selected source declares the same terms. No source of the three, nor anything compiled from them, is distributed here.

**Lowering stack.** Rupicola, Bedrock2, its compiler, and coqutil use MIT at their respective `LICENSE` files. `coq-riscv.0.0.6` uses BSD-3-Clause in `LICENSE.txt`, copyright 2017-2018 MIT, where MIT names the institution. [The lowering snapshot](tools/opam/rupicola.lock) fixes OCaml 5.4.1, Rocq 9.2.1, and the compatibility packages. No `run.py` command invokes this stack. [regenerate.py](tools/bedrock2-lowering/regenerate.py) is run manually; [DIGESTS.md](tools/bedrock2-lowering/DIGESTS.md) records its output digest and size. Emitted C includes Bedrock2's load-and-store preamble and stays outside the repository.

**CompCert in the oracle switch.** CertiRocq's released metadata requires `coq-compcert >= 3.17`; [the CertiRocq snapshot](tools/opam/certirocq.lock) installs 3.18 from the official `AbsInt/CompCert` archive, including `ccomp`, `clightgen`, and Rocq libraries. The reviewed 3.18 `LICENSE`, blob `54b36ed7433fa5dff6479550725677343c8e9d50`, from the archive opam verified by its SHA-256 `564b312b3ed3162f02605f0108feb555bd28fe7a80b97ea269c546bcc60c1cf0`, is byte-identical to 3.17. Proof and QuickChick switches contain no CompCert.

Opam supplies the download URL and archive hash; this repository records package versions only. No compiler source, `.wasm`, `.vo`, or vector output from that switch is tracked. The recorded use is a research and evaluation oracle; commercial use requires the separate agreement identified below.

No repository tool invokes the oracle switch's `ccomp` or `clightgen`. The `ccomp` path supplied manually to the lowering driver instead identifies the separate SECOMP compiler measured by the implementation plan. CertiRocq imports CompCert's dual-licensed `lib/`, `common/`, `export/`, selected `cfrontend/` files, and architecture `Archi.v`; its Wasm backend uses `lib/`, `common/`, and `Archi.v`. These offer `LGPL-2.1-or-later`. The installed backends, driver, and binaries outside that subset remain unused here.

**CertiRocq's CompCert printers.** CertiRocq's release archive, verified under opam's SHA-512 `9ef925f78e399c6d8a6bf8f78023157786eccc59ea4673c06a09317cb391310e95d29b8d47e0524d99b09753c7436fcf05954ec74c247dff959fc7193ea87d5f`, carries four CompCert files twice. `plugin/static/` and `cplugin/static/` each hold `camlrocq.ml`, `printAST.ml`, `printClight.ml` and `printCsyntax.ml`, every one headed copyright INRIA and distributed under a GNU licence and also under the INRIA Non-Commercial License Agreement. The GNU licence is `GPL-2.0-or-later` for `plugin/static/camlrocq.ml`, SHA-256 `403664815f214acd90b82467e73e62c2dd5b297fb5bb0c8eec11f8cbcc565be9`, and `LGPL-2.1-or-later` for its `cplugin/` copy and the six other files; `printClight.ml`, SHA-256 `22b91692ee57463479989352beccc15b007c20a1d0634737db953847d6d94f0d`, is the same in both. `plugin/_CoqProject` compiles the `plugin/` copies into `certirocq_plugin.cmxs`, the ML module that `From CertiRocq.Plugin Require Import CertiRocq` loads, so every oracle run executes them, and `cplugin/_CoqProject` compiles the other copies into the vanilla plugin; CertiRocq's package installs both. Each file's GNU option governs that use, as the LGPL option does CompCert's dual-licensed subset. Nothing built from them is distributed here.

**CertiRocq's `CpdtTactics.v`.** The same archive carries `libraries/CpdtTactics.v`, SHA-256 `6c7a48ae27bb8ccf9ed0d7dcf00eb7c48115e07bb888dbd5ab66e66ba81ccddf`, Adam Chlipala's tactics from *Certified Programming with Dependent Types*, copyright 2008 to 2012, under `CC-BY-NC-ND-3.0`. CertiRocq's build compiles it, and CertiRocq's package installs its source and its `.vo` as `CertiRocq.Libraries.CpdtTactics`. Proofs in CertiRocq's `LambdaBoxLocal`, `LambdaANF` and `Libraries` theories use its tactics; no module the oracle's `CertiRocq.Plugin` requires loads it, and tactics leave nothing in the extracted plugin. The tracked tree copies and modifies nothing from it, and nothing built from it is distributed here.

**The oracle's switch is built only on the local machine.** The native or the container recipe builds it there, and no CertiRocq build runs on a hosted runner. The CompCert printers are settled: under their GNU options, running them carries no condition, and nothing built from them is distributed. CompCert's files outside the dual-licensed subset, which the switch builds and installs, are used under the agreement's grant for educational, research or evaluation purposes and never "in connection with any activities which purpose is to procure a commercial gain to you or others" (sections 2 and 3), which is the research and evaluation use recorded above. `CpdtTactics.v`'s `CC-BY-NC-ND-3.0` grants reproduction, inclusion in a collection and distribution, with "such modifications as are technically necessary to exercise the rights in other media and formats" (section 3). It forbids any exercise of those rights "primarily intended for or directed toward commercial advantage or private monetary compensation" (section 4(b)), and grants no right to make an Adaptation, a form in which the work is "recast, transformed, or adapted". Its text does not say which of those a compilation to `.vo` is. The project accepts local builds of the switch, each of which reproduces the file and compiles it, for research use with nothing from it distributed.

**QEMU and the capability library.** QEMU's root `LICENSE` releases the emulator under GPL version 2. Untagged source permits version 2 or later; contributions to `bsd-user/`, `linux-user/`, `hw/vfio/`, and `hw/xen/xen_pt*` are version 2 only. The Tiny Code Generator is mostly BSD or MIT, with other terms on some parts. Any reinstated emulator route must retain its separate distribution policy.

The narrowed `cheri-compressed-cap` library remains separable from the QEMU integration. It is derived from the library's own upstream under BSD-2-Clause and currently resides beside the fork in the unpublished repository. No local tool builds or checks it. Its current location is a development choice; the recorded license permits later incorporation independently of QEMU.

<!-- /generated:development-tools -->
#### Inference benchmark dependencies

The llama.cpp review on 2026-09-05 covers commit `427291b5b34cd914a31b3fd3b61a68f6184f4b9f`, build tag `b10816`, reporting `0.4.0-dev`. The `v0.4.0` release is the distinct commit `5266f24da75dc449bd56cbed7addb9c8e4a6a73e`. The root MIT license credits the ggml authors, copyright 2023-2026, and also governs `ggml/`.

The dependency review records these separate notices:

- `vendor/cpp-httplib/LICENSE`: MIT, yhirose, 2017.
- `vendor/nlohmann/json.hpp` and `licenses/LICENSE-jsonhpp`: MIT, Niels Lohmann, 2013-2025.
- `vendor/stb/stb_image.h`: MIT or public domain, Sean Barrett, 2017, stated at the file's end.
- `vendor/miniaudio/miniaudio.h`, v0.11.25: public domain or MIT No Attribution, David Reid, 2026, stated at the file's end.
- `vendor/sheredom/subprocess.h`: Unlicense, in the header.
- `vendor/hash/sha1/`: public domain in the header; `sha256/`: public domain, Igor Pavlov, in the header and `LICENSE`.
- `vendor/hash/xxhash/`: BSD-2-Clause, Yann Collet, 2012-2023, in the header and `LICENSE`; `rotate-bits/LICENSE.md`: MIT, William Casarin, 2021. The `hash.cpp` wrapper uses the root terms.
- `gguf-py/LICENSE`: MIT, Georgi Gerganov, 2023.
- `tools/ui/src/lib/vendors/`: `nerdamer-prime` is MIT, together-science, 2023; `decimal.js` is MIT, Michael Mclaughlin, 2025; `big-integer` is Unlicense.

The measured build uses the CPU backend with `GGML_NATIVE=ON`, `GGML_CPU_KLEIDIAI=OFF`, and `LLAMA_CURL=OFF`. No Arm kernel dependency is fetched, and absent OpenSSL disables cpp-httplib HTTPS. Targets are `llama-bench`, `llama-completion`, `llama-perplexity`, `llama-cli`, and `llama-gguf`, plus their libraries. The build also produces `libllama-server-impl.so`, which is not invoked. No server executable, web front end, or `gguf-py` is built or run. All source and outputs remain in the external `/root/build/` lane.

**Model weights.** `Qwen/Qwen3-4B-GGUF` at Hugging Face revision `bc640142c66e1fdd12af0bd68f40445458f3869b` uses Apache-2.0, copyright 2025 Alibaba Cloud. The 2026-09-05 review records `license: apache-2.0` in the README and a 11,544-byte `LICENSE`, SHA-256 `5de36594c10839788a8c589443a8ef9d8b8d17c65a1b5807206ae037fc36c6bd`. Official GGUF files are downloaded into the build lane and verified against the upstream tree's SHA-256 values. None is tracked or distributed. The selection review records no official GGUF for `HuggingFaceTB/SmolLM3-3B`, Qwen Research terms for `Qwen/Qwen2.5-3B-Instruct-GGUF`, and gated access for Llama 3.2.

**Ternary static comparison.** Q12 uses the publisher's own
`prism-ml/Ternary-Bonsai-4B-gguf` conversion at revision
`a3eb42bafe873f9686bc97486c43b72ef7d75ec8`. Its `LICENSE` was read at that
revision on 2026-09-14: Apache-2.0. `NOTICE.txt` attributes Prism ML, Inc.,
2026-present, and the Qwen3-4B base to Alibaba Cloud, and requests attribution
for deployment or redistribution. The model remains untrusted data in the
external experiment lane; no weight, executable, upstream source or notice is
redistributed in this tree. The selected `Ternary-Bonsai-4B-Q2_0_g64.gguf` is
checked against the same revision's publisher tree before loading. The
instrument is the existing `427291b5` llama.cpp pin above, with the root license
and applicable dependency notices at that exact checkout. This use
adds a static comparator, not an admitted inference runtime or a target rate.

### Contained compiler observer

Q39's [private distribution-tool prerequisite](docs/implementation/contracts/contained-checker-observation.md#private-distribution-tool-prerequisite)
owns the exact Ubuntu archive, signed-index and package identities selected on
2026-11-09. The checksum-verified packages' own
`usr/share/doc/<package>/copyright` files were read before executable adoption.
`linux-perf` 7.0.0-43.43 states GPL version 2, with copyright-file SHA-256
`4ab34baa23c94237ffef144c80348b982d2d8e814c46b3a6a3538a706ef26114`.

The `libdw1t64`, `libdebuginfod1t64` and `libdebuginfod-common` 0.194-4 notices
share SHA-256
`2409860c86675ab33f8ad22480608faf849cbc2559d6478f708c23c508a1dbf2`.
They give the elfutils libraries, backends, configuration and debuginfod code
`LGPL-3.0-or-later OR GPL-2.0-or-later`, with the source population's GPL-3.0-or-later,
glibc-derived headers' LGPL-2.1-or-later, parser's Bison exception and manual's
GFDL-1.3-or-later without invariant-section notices retained in the reading.
`libnuma1` 2.0.19-1build1's notice, SHA-256
`179c34f5e56cd0b6b73dd7970a97357ee784e2236e8293826656c7ebb3bface7`,
distinguishes the LGPL version 2.1 library from GPL version 2 numactl/demo code.
`libtraceevent1` 1:1.8.7-1's notice, SHA-256
`dfe0087e71481d9a146c4edf8caaf57d6b5364d709f4d0b1125976302df93e67`,
gives the library LGPL-2.1 with separately listed GPL-2.0 build, header and plugin
files. Package-level notices do not erase these file-level distinctions.

The intended use is a separate native diagnostic executable and its runtime
libraries, extracted privately under the assigned build lane for the bounded
independent observation controls. No source, package, executable, library or
debugger data is conveyed in this tree, linked into an authored deliverable or
installed into a shared toolchain. Native evidence retains the exact own notices
and acquisition records. A different package population or distribution requires
a new reading; these terms supply no unwind, kernel-compatibility or compiler
qualification verdict.

The [parent-owned debugger candidate](docs/implementation/contracts/contained-checker-observation.md#private-debugger-acquisition)
uses seven Ubuntu packages authenticated against the signed resolute index.
Their archived `usr/share/doc/<package>/copyright` members were read on
2026-11-24 before adopting executable bytes.

- `gdb` 17.1-2ubuntu1's notice, SHA-256
  `f086271f518bf68f2bddf1556f753ae2a330a6e0072e33d9dcd0bbd2fa1c5858`,
  states GPL-3.0-or-later for the general source population. The notice
  separately lists GPL-2.0-or-later, LGPL-2.0-or-later,
  LGPL-2.1-or-later, BSD-3-Clause, GPL-3.0-or-later with the GCC Runtime
  Library Exception 3.1, and the joint GPL-3.0-or-later and
  LGPL-2.1-or-later terms for `gdb/gdb_proc_service.h`.
- `libbabeltrace1` 1.5.11-5build1's notice, SHA-256
  `c8244eb5b320c189de956325580d3314b35a4b6fb566a18b8f96878e12f430b3`,
  states MIT for the general source population, GPL-2.0-only for tests,
  LGPL-2.1-only for `include/babeltrace/list.h`, and GPL-3.0-or-later
  for Debian packaging.
- `libdebuginfod-common`, `libdebuginfod1t64` and `libdw1t64` 0.194-4
  carry the byte-identical elfutils notices and terms recorded above.
- `libsource-highlight-common` and `libsource-highlight4t64`
  3.1.9-4.3build2 share notice SHA-256
  `f8305da6853fc5ef976007d88526130c2f011ea100010fecf4c7e6100911e073`.
  The notice states GPL-3.0-or-later for the general source population
  and Expat terms for Debian packaging.

The notices reference distribution system copies of GNU license texts. The
intended use is private, unmodified execution of a separate debugger and its
runtime dependencies in the assigned native lane. Exact archives, notices and
debugger data stay in that lane for local diagnostics. The public tree records
their identities and terms.

## Read ahead of a later milestone

These reviews support future incorporation decisions in the [implementation plan](PLAN.md). No candidate source is vendored or fetched here. Existing RTL and cryptography references are identified in [the submodule table](#pinned-as-submodules). Review the applicable terms at the milestone that would incorporate a component.

### Post-CompCert validation references

On 2026-12-12, [U-26-i](docs/assurance/encoding-validation.md) reviewed
two research artifacts for their proof interfaces. Both remain reading
references. FreeHold incorporates and distributes no source, generated proof,
compiled library or executable from either artifact.

- **CompCertELF.** The [authors' OOPSLA artifact](https://flint.cs.yale.edu/flint/publications/compcertelf.html)
  points to `CertiKOS/compcert`, branch `oopsla-arti`. At
  [`d537ac441ff2fb25afbab3c423499b71da868e22`](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/LICENSE),
  the root `LICENSE` covers CompCert 3.0.1. Its GPL-2.0-or-later option
  for named files omits the ELF passes, x86 relocation proofs and compiler
  driver. The [driver](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/driver/Compiler.v)
  carries the INRIA non-commercial notice.
- **Verified assembler.** [Wu et al., APLAS 2023 artifact v2](https://zenodo.org/records/8363543),
  `verified-assembler.zip`, SHA-256
  `88cdbfadd790f83ccad638d942a0afa73f7356106f4f5f052f952cff77b9b66f`.
  The deposit lists CC BY 4.0. The archive's `verified-assembler/LICENSE`
  covers CompCert 3.8 and omits `assembler/`, `csled/` and
  `riscV/TranslateInstr.v` from its GPL-2.0-or-later option.
  Both `driver/Compiler.v` and `riscV/TargetPrinter.ml` carry the INRIA
  non-commercial notice. The metadata alone leaves redistribution of
  this combined source unresolved.

Both root agreements restrict use to non-commercial purposes, limit
derivative work to academic non-commercial research, require the same
terms on distribution and require research credit. Both direct commercial
users to a separate AbsInt agreement. M1.1a's [compiler containment](#compcert-and-secomp)
grants no rights in these extensions. Any proposed adoption needs a fresh
reading of the exact dependency closure and rights for the intended use
and distribution, including the contributors' additions.

### Selected implementation-source reuse

The readings below select implementation starting points and proof-interface
patterns at their linked owners. CHERIoT Rust's selected source and nested LLVM
instruments were re-read on 2026-12-24. No compiler, runtime, analyzer, proof
source, compiled object or dependency package is incorporated or conveyed by
these selections. Each actual incorporation must read its full closure; source
selection supplies no accepted local proof.

Rust's `REUSE.toml` includes an annotation for
`compiler/rustc_middle/src/ptrauth/llvm_siphash/tests.rs`, retaining its LLVM and
Rust notices under `Apache-2.0 WITH LLVM-exception AND (Apache-2.0 OR MIT)`.
The root grants and nested LLVM license texts are unchanged; the root grant does
not replace this file-specific declaration.

| Source and exact edition | Instruments read | Intended use and remaining licence boundary |
| --- | --- | --- |
| [CHERIoT Rust `671b8a3a`](https://github.com/CHERIoT-Platform/cheri-rust/tree/671b8a3afa699893b0c69490b29f932a5d604b44) | `LICENSE-MIT`, `LICENSE-APACHE` and `COPYRIGHT`: Apache-2.0 OR MIT except stated exceptions; `src/llvm-project` pin `fd016fee` has its own `llvm/`, `clang/` and `lld/` instruments, Apache-2.0 with LLVM exceptions, legacy NCSA text and file-specific exceptions | Functional capability-aware compiler baseline for the [certifying Rust producer](docs/assurance/proof-reuse/languages.md#cheriot-rust-selected-functional-capability-aware-compiler-baseline). No compiler source is redistributed. Future build/runtime closure, standard libraries and conveyed dependencies retain their separate notices; the root grant does not classify all Cargo/LLVM dependencies. |
| [GarageDoor's Fiat-Crypto `36676697`](https://github.com/mit-plv/fiat-crypto/tree/36676697ca59b0b3d8bcc477dac1eacda89e921c) | `COPYRIGHT`, `LICENSE-MIT`, `LICENSE-APACHE` and `LICENSE-BSD1`: MIT OR Apache-2.0 OR BSD-1-Clause | [Q35d's integration recipe](docs/assurance/proof-reuse/systems.md#sys-garagedoor-a-composed-software-image-theorem-with-explicit-machine-entry-conditions), read as proof architecture. This historical artifact selects its own nested sources and changes no current Fiat pin or emission provenance. No theorem or extensionality premise is imported. |
| [PoWER `41cab950`](https://github.com/microsoft/verified-storage/tree/41cab95051229ebd457b4eed7fc111e3e7c9099c), with Perennial `a6e069e3` | Microsoft's `LICENSE.txt` and Perennial's `LICENSE`: MIT | [Storage crash-interface design](docs/assurance/proof-reuse/systems.md#sys-power-write-permissions-joined-to-a-crash-invariant-in-perennial). No Verus service or Goose runtime is imported; actual Rocq dependency closure and the local bit-tear adapter require qualification before theorem reuse. |
| [Sailor `55faed60`](https://github.com/neeluk7/sailor_artifact/tree/55faed606bdff9655be32681384dc4e748c0cec7) | Root `LICENSE`: Apache-2.0 | [Bounded context-state adapter](docs/assurance/proof-reuse/hardware.md#hw-17-sailor-dependency-analysis-and-context-switch-test-generation). Read separate Sail/Isla/model grants before copying or executing their sources; no upstream setup script or symbolic-model patch is applied to the acceptance toolchain. |
| [Granite `cd302ac1`](https://github.com/mit-plv/granite/tree/cd302ac10b18b3ddb82382afaaff7d2d5e003e12) | Root `LICENSE`: MIT | Leakage-composition reference. Exact Quartz gitlink `9f6251db92234ad3b901977a81de4445b7b0b0c4` is unavailable through inspected public endpoints, so its source/terms and complete build closure remain unqualified. No substitute revision is selected. |
| [Archived MachCSL Rocq `e2d23d62`](https://github.com/mit-pdos/xv6iris/tree/e2d23d627ae3e9c9520399121d260f11592df45f) | No grant established from the complete tracked path inventory, README or inspected proof headers | Source-location reference only. First-party terms are required before copying/adapting the proof machinery; the xv6 kernel's grant does not establish the proof development's terms. The maintained Lean edition is not the selected local prover. |

NoC-Out remains a paper reference because the exact 2026 artifact and its terms
have not been established. AUCurves's inspected root `LICENSE` at `f854fc6a`
states MIT; its ML-KEM and Keccak bridge limitations are proof-scope refusals in
[the crypto inventory](docs/assurance/proof-reuse/crypto.md), not a licensing
refusal or a claim about every result in that project.

### Bonsai 2 and Swift model research

The [Bonsai 2 assessment](docs/performance/bonsai2-assessment.md) is a source
review for a prospective Q4b experiment. On 2026-09-19,
`prism-ml/Ternary-Bonsai-2-27B-gguf` revision
`6ed5e12bf84b7a63069882c91dd9e9218647d17b` was reviewed at its own
[LICENSE](https://huggingface.co/prism-ml/Ternary-Bonsai-2-27B-gguf/blob/6ed5e12bf84b7a63069882c91dd9e9218647d17b/LICENSE)
and [NOTICE.txt](https://huggingface.co/prism-ml/Ternary-Bonsai-2-27B-gguf/blob/6ed5e12bf84b7a63069882c91dd9e9218647d17b/NOTICE.txt):
Apache-2.0, with Prism ML, Inc., 2026-present, and Qwen3.8-27B/Alibaba Cloud,
2026, attribution. Intended use is model data for comparison in an experiment
lane, with required notices retained if later redistributed. This review
incorporates no weights, runtime source, executable or upstream notice. Any
selected runtime needs its own exact-revision and compiled-dependency review;
Q12's stock llama.cpp review does not cover Prism's fork or newer upstream
Hadamard support.

`ukisai/Swift-Qwen3.8-27b` revision
`048328f4059015b63f860a453bf94834af0db683` was reviewed on the same date at its
[LICENSE](https://huggingface.co/ukisai/Swift-Qwen3.8-27b/blob/048328f4059015b63f860a453bf94834af0db683/LICENSE)
and [NOTICE](https://huggingface.co/ukisai/Swift-Qwen3.8-27b/blob/048328f4059015b63f860a453bf94834af0db683/NOTICE).
The Swift contribution uses Swift Open License v1.0, with a revenue-conditioned
commercial-use grant and separate enterprise licensing. Its Apache-2.0 base
does not make the trained contribution Apache-2.0. No Swift weights, deltas,
training data or outputs are selected for incorporation. The assessment takes
the general post-training idea as a research input; independently authored
training must identify its own permitted code and data. Reusing Swift or its
ThinkingCap transfer component requires a separate provenance and terms decision.

The same distinction applies to `ukisai/Swift-1.5-Qwen3.8-27b` revision
`b4c84d42903a8646b25857eb2827288d92ed85a4`, reviewed on 2026-10-22 at its
[LICENSE](https://huggingface.co/ukisai/Swift-1.5-Qwen3.8-27b/blob/b4c84d42903a8646b25857eb2827288d92ed85a4/LICENSE)
and [NOTICE](https://huggingface.co/ukisai/Swift-1.5-Qwen3.8-27b/blob/b4c84d42903a8646b25857eb2827288d92ed85a4/NOTICE).
Its notice identifies further post-training of Swift 1.0 and retains the
Swift Open License v1.0 for UkisAI's contribution. Its results are research
references, not an incorporation of weights, deltas or training data.

`ukisai/Swift-Bonsai-2-GGUF` revision
`a3bdac086bbb6b04d87d0108d18943b5f63868f7` has a separate terms reading on
2026-10-22: its own
[LICENSE](https://huggingface.co/ukisai/Swift-Bonsai-2-GGUF/blob/a3bdac086bbb6b04d87d0108d18943b5f63868f7/LICENSE)
is Apache-2.0, and its
[NOTICE.txt](https://huggingface.co/ukisai/Swift-Bonsai-2-GGUF/blob/a3bdac086bbb6b04d87d0108d18943b5f63868f7/NOTICE.txt)
retains Prism ML and Qwen3.8/Alibaba Cloud attribution. The intended prospective
use is model-data comparison of the released merged files, with those notices
retained if later redistributed. This grant is read from that release; it is
not inferred from Swift Qwen's terms. No weights, notice, runtime, training data
or outputs are incorporated here. The experimental quality evidence and
unestablished complete training provenance remain separate selection questions.

### Muse Spark Open model research

The [Muse Spark Open assessment](docs/performance/muse-spark-open-assessment.md)
is a source review for a prospective larger-resource Q4b comparison.
`meta-models/Muse-Spark-Open-816B-A42B` revision
`0fb02478b02565b2ce7fc57e6051c91172774ac9` was reviewed on 2026-10-22 at its
own [LICENSE.md](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B/blob/0fb02478b02565b2ce7fc57e6051c91172774ac9/LICENSE.md),
including its attached usage policy. The Muse Model License permits
modification, fine-tuning and distillation subject to conditions, including
notice and policy retention, a prominent "Built with Muse Spark Open"
attribution, and usage restrictions. A model-as-a-service business above the
specified aggregate revenue threshold needs a separate agreement; the text
exempts research, internal use and the stated product-feature cases from that
condition. Its definition of derivatives includes models improved using
outputs, so a distilled student does not automatically escape the terms.

These are custom terms, not an Apache-2.0 grant. Intended future use is model
data in a comparison lane, subject to a decision on the selected artifact's
terms and intended use before downloading weights, training or distribution.
This review incorporates no weights, code, notices, training data or outputs
and selects no Muse derivative for the shipped system. NVFP4 exports and any
runtime need their own exact-revision review before use; the BF16 reading does
not establish their complete dependency terms.

### The RTL substrate

The scalar datapath, tag controller, bring-up SoC, and RoT references are already pinned. Vector and matrix candidates remain under advance review:

| Component | Upstream | License | Read from |
| --- | --- | --- | --- |
| Ara, V-class vector unit | `pulp-platform/ara` | `SHL-0.51`, Solderpad Hardware License v0.51 | Root `LICENSE` |
| Gemmini, M-class matrix unit | `ucb-bar/gemmini` | `BSD-3-Clause`, The Regents of the University of California | Root `LICENSE` |

The scalar review applies to `lowRISC/cva6-cheri`, whose file-specific terms are recorded above. The base `openhwfoundation/cva6` project has no separate incorporation route here.

Solderpad v0.51 permits use, modification, sublicensing, and distribution, subject to license retention, modification notices, source attribution, and applicable NOTICE content. Its text expressly permits an Apache-2.0 election. Later Solderpad forms in the CHERI-CVA6 tree also permit that election.

The reviewed RTL licenses contain no reciprocal, field-of-use, or source-disclosure requirement. No CERN Open Hardware license variant is part of this plan.

The R1b scalar-width build staging consumes the selected `0c7b3adf` sources under
the same Apache-2.0 election. The guarded transform registry retains each original
notice and adds a modification notice to the native staged derivative. Source
identity, match counts, output identity and staged diffs are recorded; no imported
module body is copied into tracked `rtl/`.

For R1c-ii's authored UART character wrapper, the `4b9bec92` Mocha pin's
`hw/vendor/lowrisc_ip/ip/uart/rtl/uart_reg_pkg.sv` and `data/uart.hjson` were read
with `LICENSES/Apache-2.0.txt` on 2026-09-29. Those interface sources identify
Apache-2.0. The wrapper's generated constants use that declared register layout;
no UART implementation body is imported. This interface use neither qualifies
the complete OpenTitan UART nor changes the existing primitive dependency route.

### The bring-up Wasm interpreter

[The porting guide's Servo entry](docs/implementation/userspace-porting.md#the-bring-up-wasm-interim-the-pin-and-what-its-ranking-reads-as-here) names a pure-Rust interpreter standing in as the unverified bring-up interim ahead of the R-14-013a platform engine. Nothing is vendored, fetched, gitlinked or installed for it; [the requirements register's §18](docs/requirements-register.md#18-realization) places the whole browser program past the first release, so this is a reading taken at the pin rather than an incorporation.

| Component | Release | Upstream | License | Read from |
| --- | --- | --- | --- | --- |
| Wasmi, bring-up Wasm interpreter | `v2.0.0`, released 2026-09-01 | `wasmi-labs/wasmi` | `MIT OR Apache-2.0`, at the recipient's option | Root `LICENSE-APACHE` and `LICENSE-MIT`; the README's dual offer |

The review on 2026-09-14 reads the terms at that release. The workspace `Cargo.toml` states `license = "MIT/Apache-2.0"`, `edition = "2024"` and `rust-version = "1.86"`; the README offers the work under either the Apache License version 2.0 or the MIT license at the recipient's option, and dual-licenses contributions on the same terms. The normalized expression for that offer is `MIT OR Apache-2.0`. Both instruments are permissive, and neither requires source disclosure nor restricts a field of use.

This project takes no election here, the component being read rather than incorporated; the election belongs to the milestone that would admit it. Two facts about the pin bear on that milestone beside its terms: the upstream's default feature set enables `memory64`, which R-14-013b requires as part of the complete curated and proved Core 3.0 engine, and the same release names support for [WebAssembly's deterministic profile](https://github.com/WebAssembly/profiles/blob/main/proposals/profiles/Overview.md) as a build-configuration option. Neither default or flag supplies the platform engine's proof. Neither is a licensing question, and both are recorded where the interim is defined.

### WebAssembly toolchain and Rocq-extraction readings

These terms were read on 2026-10-02 at the revisions below, from each tree's own license files and package metadata. The [proof-reuse subject records](docs/assurance/proof-reuse.md#inventory-by-obligation-family), the [proof-reuse bearing record](docs/assurance/proof-reuse-bearing.md) and the [Wasm execution contract](docs/implementation/contracts/wasm-execution.md#research-selection) own what each source is used for. Nothing from any of them is vendored, fetched, gitlinked, built or installed here. No milestone reads their source, so no edition is pinned, and no license election is taken for a reading. A milestone that would incorporate one re-reads its instruments at the revision it selects.

| Component | Revision read | License, and the instrument read |
| --- | --- | --- |
| Scry, Wasm abstract interpreter | `pulseengine/scry` `8e6bed142052bd94446716a36cd523f663001c20`, one commit past `v3.3.0` | `MIT OR Apache-2.0`: `LICENSE-MIT`, SHA-256 `e9c9bae04c6bf2cb4255c6d92dc49a3f9e688da74cd135e7c0b56636bb29f853`, and `LICENSE-APACHE`, SHA-256 `aecfec9390fd1dbac1071ae336dd37f59ae8a2062bc089a9a632550a6c5ca2b0`; the workspace `Cargo.toml` declares the same expression |
| Ordeal, certificate-checked QF_BV solver | `pulseengine/ordeal` `97d314fc3cbf1868969fe3617bb7df4555cc4e29`, at `v0.27.0` | `Apache-2.0`: `LICENSE`, SHA-256 `47b2b7375318c574ef44d0def1e28d296e8bac5940d24d2694f5d99e7053b780`, its appendix's copyright line unfilled; `Cargo.toml` declares the same |
| Encore, bytecode VM for Rocq-extracted Scheme | `vbergeron/encore` `775de176316168a061b454aadc0219bb33f69fe3`, at `v0.1.6` | `Apache-2.0`: `LICENSE`, SHA-256 `34e04b62241001f7a7cb99ceafd4995663591367a9965153ee327162034ed922`, the terms through *END OF TERMS AND CONDITIONS* with no appendix; `Cargo.toml`, `dune-project` and `rocq-encore.opam` declare the same |
| Encore's benchmark suite | `vbergeron/encore-benchmarks` `a2a8b395944406475d2bd4a180b806812d9fbbe6`, untagged | `Apache-2.0`: `LICENSE`, SHA-256 `1eb85fc97224598dad1852b5d6483bbcf0aa8608790dcc657a5a2a761ae9c8c6`, its appendix unfilled; `certirocq/runtime/` carries other notices, read below |
| Synth, Wasm-to-native compiler | `pulseengine/synth` `98b0ad7e6879309efc1a9842d84539cfacc4c986`, eight commits past `v0.79.0` | `Apache-2.0`: `LICENSE`, SHA-256 `89a9d047bd3ca18bbe90a73b042a1e6eb22c17ecaa4c5c97e98ba7793f38926a`, its appendix naming copyright 2024 PulseEngine; `Cargo.toml` declares the same |
| Gale, Zephyr kernel primitives in Rust | `pulseengine/gale` `0451acb36efbea86149b2fcc01e99bdba033c596`, six commits past `v0.10.0` | `Apache-2.0`: `LICENSE`, byte-identical to the benchmark suite's; `Cargo.toml` declares the same |
| Kiln, Wasm runtime | `pulseengine/kiln` `b4a0b2d86e48713b715bdec27c90d6ab58c01269`, nine commits past `v0.5.0` | `MIT`: `LICENSE`, SHA-256 `38c8a5b0dc4fcdc4b130f59a65825c0a457ece8eea709949c1f78dc4d89bfc77`, copyright 2025 Ralf Anton Beier; the workspace `Cargo.toml` declares the same |
| Loom, Wasm optimizer | `pulseengine/loom` `b47c36851942de35498bf6d97b0624bc96004374`, 31 commits past `v1.4.1` | `Apache-2.0`: `LICENSE`, SHA-256 `0e0d76539e6ed39deb3c0137b61755a0f3952af5dd91e87ae833cd9f27f00ade`, its appendix naming copyright 2025 PulseEngine; `Cargo.toml` declares the same |

All eight root grants are permissive; none requires source disclosure or restricts a field of use. Three notices differ from what a root license suggests:

- **Scry's two holder lines.** `LICENSE-MIT` names Ralf Anton Beier and scry contributors, copyright 2026. The `LICENSE-APACHE` appendix names "Ralf Anton Beier and witness contributors", the holder line of a sibling PulseEngine repository. A redistribution notice would retain both as supplied rather than correct either.
- **The benchmark suite's copied CertiRocq runtime.** `certirocq/runtime/` copies CertiRocq's collector and headers beside `LICENSE-certirocq.md`, SHA-256 `3cfd8f3a746820ac545144fbd0ac15e5f55857597086a1760d350d66cca7ecca`, which carries CertiRocq's MIT notice. The suite's own README describes the directory as MIT. Two of its files say otherwise: `values.h` and `config.h` carry OCaml's header, copyright 1996 INRIA, under the GNU LGPL version 2.1 with OCaml's linking exception. Those are the terms [CertiRocq's own copies carry](#development-tools-contained-by-use), and the `LICENSE` file that header names is not in the directory. A use of the directory reads its files one by one.
- **Material reached but not read.** Synth's and Kiln's `.gitmodules` name `WebAssembly/testsuite`, and Loom's workspace depends on the `cranelift-isle` crate. Each carries its own terms, which these readings did not read.

The benchmark suite's CertiRocq variant is generated by a CertiRocq the suite builds from source, in a container image published by the suite's own hosted workflow. Reproducing that variant here would build CertiRocq, which [the oracle switch's containment](#development-tools-contained-by-use) restricts to the local machine. No build here pulls that image.

### 3GPP TS 38.212 and TS 38.331

TS 38.212 supplies the LDPC base graphs and lifting sizes needed by the FEC design. TS 38.331 supplies the RRC procedures used by radio reference state machines. The provisional freeze requires the geometry review without a build prerequisite.

**Recorded terms.** Copyright belongs jointly to the 3GPP Organizational Partners: ARIB, ATIS, CCSA, ETSI, TSDSI, TTA, and TTC. The published ETSI notice restricts reproduction and utilization without written authorization. 3GPP permits in-house copies for standard development or product design; other reproduction uses require permission through its copyright process. Free download access does not itself authorize public redistribution.

**Decision: publish without normative tables.** No normative 3GPP table is tracked. FEC interfaces are authored with base-graph, lifting-size, and list-size parameters; radio state machines are authored against TS 38.331 procedures. Builders obtain the numeric inputs from their own authorized copies at composition. The register names those parameters without reproducing their values.

Whether a transcription of numeric base-graph data alone is protectable remains unresolved. The current publication policy avoids relying on an answer. Written permission could permit tracking the tables later.

**Limitation.** This tree alone cannot compose an FEC-bearing image. Each builder must obtain and review the standards, so that component's reproducible-build account depends on external material. The table-free approach supports the proof of concept; permission remains an option for the first release.

Standard-essential patent licensing is a separate product obligation under the Organizational Partners' IPR policies and FRAND terms. This copyright review does not resolve it.

### Radio symbolic models

The following terms were checked on 30 November 2026 for [the selected radio model files](docs/assurance/proof-reuse/protocols.md#radio-source-selection). These are source-selection decisions for [R-12-043e](docs/spec.md#r-12-043e). The selected inputs remain external.

| Selected input | Terms and inspected scope | Use and distribution |
| --- | --- | --- |
| Intra-5G Xn and N2 handover models | Tamarin's [root `LICENSE` at the selected revision](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/LICENSE) contains GPLv3. The two selected model headers and the handover example's tree and `README.md` supply no separate grant. | Reference only. Tracked model text and derived transcriptions are outside the current [licensing policy](COPYRIGHT.md#terms-this-tree-does-not-carry). |
| Channel-binding 5G-AKA model | The same Tamarin [root `LICENSE`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/LICENSE) applies at the selected revision. The selected model header and the 5G example's tree and variant `README.md` supply no separate grant. | Reference only under the same policy. |
| Patched WPA2 model | The [authors' release page](https://people.cispa.io/cas.cremers/tools/tamarin/WPA2/index.html), the archive inventory and the selected model and M4 source headers establish no grant for the model. The archive's `proof_generation/ut_tamarin/LICENSE` grants MIT terms for the UT Tamarin helper and names Benjamin Kiesl, 2018. | Reference only. Obtain an explicit model grant before a tracked transcription or redistribution. |
| WPA3 SAE communication and device models | [Zenodo version 14168708 metadata](https://zenodo.org/api/records/14168708) declares CC BY 4.0 and credits the depositor as Anonymous. The selected ProVerif and ASMETA source headers and `README.md` give no further attribution. The [named paper](https://arxiv.org/abs/2603.23352) identifies the researchers. The archive also contains an IEEE errata PDF, whose terms were outside this reading. | Reference only for this intake. Confirm model-specific attribution before reuse, preserve attribution and mark changes under CC BY 4.0, and keep third-party material outside any selected source closure until its terms are read. |
| Patched Bluetooth Passkey Entry and Numeric Comparison model | The [root `LICENSE` at the selected OSU revision](https://github.com/OSUSecLab/bluetooth-pairing-formal-verification/blob/af6cb0be306aad98a201705942f81cd80b6075f6/LICENSE) grants MIT terms, copyright 2022 Computer Security Laboratory @ OSU. The selected file header identifies the patched PE/NC model. The inspected tree has no separate notice for `patched/`. | U-18 may use the pinned model as the source of the bounded pairing transcription. Include the upstream copyright and permission notice with copies or substantial portions and keep the MIT-covered source and the scope of its derived material identifiable. |

### The cryptography upstreams

The cryptography milestone distinguishes generated arithmetic, authored specifications, validation vectors, and independent comparators. Initial licensing reviews were recorded on 2026-08-31; later measurements identify their dates below.

| Component | Standing taken | What it is |
| --- | --- | --- |
| Fiat-Crypto | [Pinned as a submodule](#pinned-as-submodules). Recorded generation at `88d4884b` emits `tools/generated/fiat-crypto/25519_32.h` and `p256_32.h`; the [emission record](docs/implementation/fiat-crypto-emission.md) and manifest bind source and output. Historical build measurements retain their measured revisions. | Required classical field arithmetic, admitted by a recorded derivation. |
| VST's `sha/` and `hmacdrbg/` | Reviewed, not acquired. The directories use BSD-2-Clause through `LICENSE` and `LICENSE-OPAM`; the project authors its own specifications. | SHA-256 and HMAC-DRBG-SHA-256 specifications, refinement proofs, and an FCF security proof. |
| FIPS 202/203/204/205 and NIST ACVP known-answer vectors | Publication and immutable ACVP-source license reviewed. The tracked ML-KEM/ML-DSA and boot-signature campaigns fetch through [one pin owner](tools/vos/acvp.py) holding each source hash and retain the NIST notice; downloaded data remain native build inputs. | Validation inputs for authored primitives. |
| Behavioral oracles | HACL* at `f5572590` and libjade at `6446919b` remain [pinned leads](#pinned-as-submodules). The independent campaigns use privately built OpenSSL 3.5.9. | Independent functional comparisons, without claiming the unrun HACL*/libjade qualification. |

#### Fiat-Crypto

The register requires each field-arithmetic implementation to trace to a Fiat-Crypto derivation. The recorded run at `88d4884b1206953d47654a6d91b0fab7849a4866` produces the two static 32-bit inclusion headers in `tools/generated/fiat-crypto/`. Its [emission contract and record](docs/implementation/fiat-crypto-emission.md) state the field scope, exact commands, wrapper, replay checks and remaining target obligations. The adjacent manifest records raw and wrapped hashes, the generator identity and every archived gitlink revision. This incorporates the emitted field routines only, without incorporating a complete curve protocol, generator binary or proof library.

`COPYRIGHT` offers `MIT OR Apache-2.0 OR BSD-1-Clause`, with full texts in `LICENSE-MIT`, `LICENSE-APACHE`, and `LICENSE-BSD-1`; there is no root `LICENSE`. This project elects Apache-2.0, including its express patent grant. The other upstream options remain available for a later use. [The generator-build record](#the-fiat-crypto-generators-own-build) covers its dependencies separately.

#### VST

The review at `f384d2db` identifies BSD-2-Clause coverage for the VST opam distribution and test suite, including `sha/`, `hmacdrbg/`, and `hmacfcf/`. `LICENSE-OPAM` credits Andrew W. Appel et alia, copyright 2007-2022. Hub submodules such as FCF, Interaction Trees, and Paco retain their own licenses and are outside that distribution. The repository also contains `compcert/` and `compcert_new/`; the latter includes files outside CompCert's dual-licensed subset.

The package route has two practical limits:

- It still installs CompCert. At the reviewed source commit, `coq-vst.opam` requires `coq-compcert >= 3.15` and `< 3.17~`, incompatible with the current oracle resolution.
- It does not install the selected cryptographic developments. The `vst` target builds `msl veric floyd simpleconc`; installation selects `veric`, `floyd`, and `progs`. The `sha`, `hmacdrbg`, and `hmacfcf` developments belong to `make test3` and are not installed.

**Decision: author the specifications.** [Sha256.v](proofs/Sha256.v) and [HmacDrbg.v](proofs/HmacDrbg.v) follow FIPS 180-4, FIPS 198-1, and SP 800-90A, as [Keccak.v](proofs/Keccak.v) follows FIPS 202. No VST material is installed, pinned, copied, or quoted here.

The decision records independent compatibility and proof-assumption findings:

- On 2026-09-06, `opam install coq-vst --dry-run --show-actions` in `rocq-9.1.1` selected `coq-vst` 3.1beta, whose Coq range is `>= 8.19` and `< 8.21~`. It proposed removing Rocq core/runtime 9.1.1, Stdlib 9.2.0, Sail stdpp 0.20.2, and stdpp/bitvector 1.13.0, and installing Coq core/stdlib 8.20.1 with CompCert 3.18. A separate compatible switch avoids replacing the prover but retains CompCert's usage terms.
- VST's `msl/Axioms.v` declares dependent functional extensionality and propositional extensionality and re-exports `Stdlib.Logic.FunctionalExtensionality`. CompCert `v3.16`'s `lib/Axioms.v` declares proof irrelevance. Both files were reviewed on 2026-09-06. [The proof gate](tools/vos/cli/proofs.py), under R-05-164, currently accepts no undeclared assumptions; developments depending on these axioms fail it.

Authored specifications do not replace VST's refinement proof to C or the `hmacfcf/` security reduction required by R-05-077a. Both remain outstanding.

**Installation reading of 2026-09-28.** Against opam metadata updated on 2026-09-27, `opam install coq-vst --dry-run --show-actions` in the proof switch selects `coq-vst` 2.17, VST's non-Iris line, and adds it with `coq-compcert` 3.18, removing nothing. That CompCert bounds Rocq below 9.3, the edition [the opam guide](tools/opam/README.md) locks, and carries the INRIA non-commercial agreement into any switch that installs it. The Iris line still does not install beside the prover: for `rocq-vst` 3.2beta the solver finds no solution, its CompCert range needing OCaml below 5, and an explicit `coq-vst` 3.1beta request in the proof switch replaces the prover with Coq 8.20.1. These are solver simulations. CompCert's `common/Events.v`, which its Clight semantics requires, declares two parameters and two axioms over them, and the configured `Archi.v` adds a parameter, `abi` on aarch64, `win64` on x86_64 and `ptr64` on RISC-V; the gate refuses a loaded axiom or parameter whether or not a theorem uses it. [Q35a's record](docs/implementation/completion-log.md#q35a-record-the-verified-c-routes-blockers-and-assign-the-authored-c) holds these readings. The proof switch carries neither VST nor CompCert.

**Qualification at the locked prover.** [Q35e's record](docs/assurance/c-refinement-foundation-qualification.md) re-establishes those solver readings against the same metadata and builds in private guest switches. `coq-vst` 2.17 builds through opam with `coq-compcert` 3.18. The 2.17 release archive, SHA-256 `31574bf1c1f30120dc3b1d2174391a9dce8f3cfffdcd7e2c3ea5fb9fbeddef09`, also builds with `COMPCERT=bundled` in a switch holding no CompCert package. Its `compcert/` directory is a CompCert 3.17 subset. Every CompCert Rocq source in it outside `flocq/`, the 28 that build compiled among them, is on the dual-licensed list of the `compcert/LICENSE` it carries and is taken there under `LGPL-2.1-or-later`. The directory also carries `VERSION`, which the build reads, `Makefile.config`, `_CoqProject`, `README.md` and `doc/README`, none of them on that list, and `flocq/`, which is `LGPL-3.0-or-later` and which that build does not use. The build takes the platform `coq-flocq` 4.2.2 instead, whose `COPYING` is the GNU LGPL version 3 text, SHA-256 `da7eabb7bafdf7d3ae5e9f223aa5bdc1eece45ac569dc21b3b037520b4464768`, and whose source headers offer version 3 or any later version; the 2.17 archive's bundled Flocq was not built, while the 3.2beta archive's fails at Rocq 9.2 on a `Zmod` reference the 2.17 copy does not make. It also takes `coq-vst-zlist` 2.13, built from VST's v2.13 archive, whose `LICENSE` is byte-identical to 2.17's and does not name the zlist package; its `LICENSE-OPAM`, SHA-256 `f56eb67b076a94bdebc3c7c9a9892326724b5104d3d9aaf9388473854751690f`, grants the Verified Software Toolchain OPAM distribution, copyright 2007-2022 Andrew W. Appel et alia, under two-condition BSD terms, and its opam metadata declares `BSD-2-Clause`. That route carries VST's libraries but not the producer of a client's input: the archive's `CLIGHTGEN-LICENSE`, SHA-256 `a5c96705dab66daa873e5693dacb4083030710456137620e707e0e33e9f2c682`, states that `clightgen` is not open source and that using it needs a license, and the qualification's bundled-route client reused the Clight file the opam route's `clightgen` generated. That route does not reach `sha/`, `hmacdrbg/` or `hmacfcf/`. The 3.2beta archive, SHA-256 `4b30ad4bcf522fd8f717102fe0cc234c6a7b99d6853229bdd66a3515fbb64420`, carries the same file list under a byte-identical license and `CLIGHTGEN-LICENSE`, with different contents, and fails to build at the prover. Nothing from either archive is tracked here; the builds, their CompCert subset and the one switch holding the CompCert package stay in the guest under M1.1a's containment.

#### Validation vectors and quoted literals

**NIST ACVP.** `usnistgov/ACVP-Server` at `975de31e` states its terms in `README.md`, with no standalone license file. Its notice permits use, copying, modification, and distribution, subject to retaining the full notice, identifying the date and nature of changes, and acknowledging NIST. It states no field-of-use or non-commercial restriction.

The corpus is under `gen-val/json-files/`. The [ML-KEM campaign](proofs/campaigns/MLKEM-README.md) and [ML-DSA campaign](proofs/campaigns/mldsa-reference.md) fetch only the official files [the pin owner](tools/vos/acvp.py) holds at that revision, verify each SHA-256 before use and retain the complete README notice. The [quoted NIST notice](proofs/campaigns/mldsa-reference.md#nist-vector-notice) governs this test data; original campaign code is authored separately. NIST is acknowledged and test values are unmodified. Downloads, extracted implementations and generated test keys remain ignored native outputs, not redistributed source.

**FIPS 202.** [Keccak.v](proofs/Keccak.v) records known answers and intermediate values from `XKCP/XKCP` at `eb5244d6`, reviewed on 2026-08-31 under `tests/TestVectors/`. [The XKCP review](#xkcp) below records the scope question for those literals. The NIST genKAT harness's authorship does not establish terms for its output.

[The Sail Keccak unit tests](model/model/unit_tests/test_keccak.sail) use an independent FIPS 202 implementation cross-checked against standard-library SHA-3, plus the Keccak team's published all-zero permutation answer. They do not copy the pinned XKCP files.

**Classical validation archives.** [Sha256.v](proofs/Sha256.v), [HmacDrbg.v](proofs/HmacDrbg.v), and [RomVerifier.v](proofs/RomVerifier.v) identify the sources of their quoted answers and parameters. The 2026-09-05 acquisition record covers:

- `shabytetestvectors.zip`: `SHA256ShortMsg.rsp` and `SHA256LongMsg.rsp`, CAVS 11.0, generated 2011-03-15.
- `hmactestvectors.zip`: `HMAC.rsp`, CAVS 11.0, generated 2011-02-28.
- `drbgtestvectors.zip`: `HMAC_DRBG.rsp` in `drbgvectors_no_reseed`, `drbgvectors_pr_false`, and `drbgvectors_pr_true`, CAVS 14.3, generated 2013-04-02.
- NIST's `SHA256.pdf` example and FIPS 205, `NIST.FIPS.205.pdf`.

The archives are published beneath `csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/` in `shs/`, `mac/`, and `drbg/`; the SHA-256 example is under the Cryptographic Standards and Guidelines examples directory. FIPS 205 is published at `nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`.

The review of `nist.gov/oism/copyrights` on 2026-09-06 identifies separate software, data, and information notices. The software notice includes retention, modification, and attribution conditions and states that NIST employee software is not copyright-protected in the United States. The data notice supplies a warranty disclaimer; the information notice requests byline credit. Which applies to CAVS-generated `.rsp` files remains unresolved. The source files identify each archive, its CAVS header, and NIST; quoted answers are unmodified. No archive, document, or `.rsp` file is tracked.

RFC 4231's HMAC-SHA-256 cases have separate provenance: `rfc-editor.org/rfc/rfc4231.txt`, reviewed on 2026-09-05, copyright 2005 The Internet Society, subject to BCP 78. NIST's notices do not govern those cases.

#### Behavioral oracles

HACL* uses unmodified Apache-2.0 terms and the F*/Low* verification lineage. Libjade states `CC0-1.0 OR Apache-2.0` in `LICENSE`, with texts under `LICENSES/`, and uses Jasmin/EasyCrypt. The previous repository published a relocation notice. The maintained tree supplies `src/mlkem/avx2/sct/1024` and `src/mldsa/avx2/sct/87` with their public headers. The [separate Formosa ML-KEM review](docs/assurance/proof-reuse/crypto.md#formosa-ml-kem-correctness-and-ind-cca) covers its own revision and terms. The pins reserve reproducible comparator editions. No command builds them or computes a differential result, and no artifact is copied, vendored, or extracted from either.

The comparator role does not supply a proof assumption or enter the trust base. A later import of a post-quantum primitive from the HACL* lineage is a separate act governed by R-05-061; that lineage's ML-KEM and ML-DSA are libcrux's, not this pin's, whose only post-quantum code is FrodoKEM. R-05-022 identifies that interim F*/Z3 dependence alongside EasyCrypt's Why3/SMT; R-05-022a requires progress toward the named destination as consumers grow. The aiT, Binsec/Rel and Cranelift/Crocus exceptions do not extend to HACL*. R-05-109 and R-05-073 distinguish a comparator from an artifact on which a proof depends. Libjade has no corresponding interim entry.

The plan's exclusion of a Jasmin ML-KEM candidate for unstated licensing does not identify the licensed libjade tree. The candidate's identity remains unresolved by this review. That exclusion and the NTT deposit's assessment require review of all first-party licensing statements, including packaging, before treating the absence of a license file as decisive.

#### XKCP

XKCP is not acquired as a comparator. Its `LICENSE` at `eb5244d6` assigns different terms to different material:

- Most source and header files: CC0.
- `lib/common/brg_endian.h`: Gladman BSD notice.
- AVX2 and AVX512 Keccak assembly: CRYPTOGAMS, BSD-3-Clause or GPL.
- AArch64 assembly: Apache-2.0, ISC, or MIT.
- `Standalone/CompactFIPS202/C/genKAT.c` and unit-test genKAT sources: NIST BSD-3-Clause.
- `tests/Benchmarks/timing.h`: Apache-2.0, Google copyright.

Only published answers from `tests/TestVectors/` are quoted in [Keccak.v](proofs/Keccak.v). The directory is not named in the exceptions, but the default CC0 sentence expressly covers source and header files. Its application to vector text files remains unresolved. No license is inferred from the nearby harness or the separate ACVP repository, and the current record assigns no additional notice obligation to these literals.

### The interface-definition start-froms

The [typed IDL profile](docs/languages/idl-profile.md) uses these references for the interface layer in register section 12. Reviews were recorded on 2026-08-31. Neither source, fetch declaration, nor gitlink is tracked.

| Component | Upstream | License | Read from |
| --- | --- | --- | --- |
| WIT, type-layer syntax reference | `WebAssembly/component-model` | `Apache-2.0` | Root `LICENSE` pointer and `LICENSE-APACHE` |
| FIDL and Zircon channel, wire-layer reference | `fuchsia.googlesource.com/fuchsia` | `BSD-2-Clause` | Root `LICENSE` |

The Component Model's root `LICENSE` assigns Apache-2.0 unless a subdirectory states otherwise. The review finds no such exception. `LICENSE-APACHE` is the standard text with an unfilled copyright appendix; the hosting service's `NOASSERTION` classification does not alter it. The terms cover `design/mvp/WIT.md`.

Fuchsia's root license is BSD-2-Clause, copyright 2019 The Fuchsia Authors, with no endorsement clause. The review confirms the same text through the raw and rendered file views.

Both licenses are permissive. The profile adopts constructor names and meanings from WIT but copies no upstream text, grammar, or generated artifact. Wire-layer decisions are technical:

- WIT's Canonical ABI assumes Core WebAssembly linear memory. R-05-085 excludes Wasm as a system execution target, and local authority is represented by session-table indices.
- FIDL's bytes-plus-out-of-band-handles model informs profile sections 2, 3.3, and 4. Its unverified C++ codecs are not adopted; local marshalling uses generated Narcissus copy-once verified parsers.

The wire mapping is authored locally. Neither reference has a recorded commit; the profile therefore identifies a dated reading rather than a reproducible source pin. The Component Model provides no release or document version to substitute.

### Non-permissive upstreams, and the calls taken on them

No source from these components is tracked here. The [implementation plan](PLAN.md) records the following incorporation decisions:

| Upstream | Milestone | Terms | The call |
| --- | --- | --- | --- |
| CompCert through `upstream/SECOMP` | M1.1a, compiler | INRIA Non-Commercial License Agreement, with dual-licensed subsets and reciprocal distribution conditions | **Contained:** external build-time producer, not distributed here. |
| Vélus, `INRIA/velus` | M6.0a, control-plane compiler | Inria Non-Commercial License Agreement for Vélus, with reciprocal distribution conditions | **Contained:** external build-time producer, not distributed here. |
| seL4 `spec/` and `proof/` | M4.1a, kernel specification | `GPL-2.0-only`; `lib/` and `tools/` are `BSD-2-Clause` | **Declined:** Gallina objects are authored from the design. |

CompCert and Vélus have separate grants despite their agreements' similar form. Keeping a producer external addresses distribution; it does not remove restrictions on use.

**The resident toolchain requires a separate distribution decision.** R-13-027 makes the certifying toolchain software the device runs and R-18-004e puts it in the first release's composed configuration, so a shipped generation carries a compiler and a prover, which is distribution in the sense these agreements govern. This repository distributes no source from either upstream; explicit contained evaluation experiments invoke separately provisioned producers. A product built on a CompCert-derived backend cannot meet R-18-004e on the non-commercial grant, the verified backend passes being outside the dual-licensed subset recorded below. The routes are the independently implemented direct backend [the HoldFast verification strategy](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/docs/assurance/verification-strategy.md) prices as removing this dependency, a separate commercial agreement with the rightsholders, or a shipped component restricted to the enumerated dual-licensed files. M1.10 reads the terms of every component it would admit onto the device at that incorporation, which is where this rule puts the reading, and a component whose terms do not permit redistribution in a product image fails R-18-004e rather than shipping.

#### CompCert and SECOMP

The pinned `upstream/SECOMP/LICENSE` places the verified compiler under the INRIA Non-Commercial License Agreement. The grant is revocable, nonexclusive, nontransferable, and royalty-free, limited to educational, research, or evaluation purposes. Commercial use requires a separate AbsInt Software Usage Agreement.

The license assigns these additional terms:

- **LGPL-2.1-or-later option:** `lib/`, `common/`, specified `cfrontend/` files, `backend/Cminor.v`, `backend/PrintCminor.ml`, `cparser/`, `export/`, specified architecture files, `extraction/extraction.v`, and build files. The license enumerates the covered files.
- **LGPL-3.0-or-later:** `flocq/` and `MenhirLib/`.
- **BSD-3-Clause:** `runtime/`.

Section 4 requires distribution of the software or derivatives under the same terms without granting additional rights. This repository distributes none of that software.

**Generated hello-world client.** M1.7 publishes [gallina-hello.s](corpus/gallina-hello.s), compiled from the authored Gallina character function and C harness through the contained compiler. The selected compiler's licence was re-read for this use. The inspected assembly contains only those client functions and the authored corpus wrapper, with no compiler source, runtime helper or library body. The Bedrock2 C printer's unused preamble is excluded before compilation; generated C, installed proof libraries and the compiler remain external. The [recipe](tools/bedrock2-lowering/HELLO.md) records this boundary and reproduces the client bytes.

The verified backend passes, RISC-V backend, and SECOMP `cheririscV/` backend are outside the dual-licensed subset. M1.1b's subsequent route uses the RISC-V backend; `cheririscV/` remains a reading reference. Commercial rights to SECOMP's own contribution may require an agreement with its rightsholders separately from rights to CompCert.

VST also contains CompCert material. Its `compcert/` tree provides dual-licensed Clight material, while `compcert_new/` contains files without that option. Using opam avoids incorporating those directories into this repository, but still installs CompCert and requires review of its usage terms, as documented [above](#vst).

**Generated scalar kernel client.** [kernel-instance.s](corpus/kernel-instance.s) contains the authored firmware/entry adapter, the accepted compiler's output for the original kernel C, and the released data and measurement record. Its emitted function population maps to the authored context, executive, partition, handoff and target sources. No compiler implementation, runtime helper or external library body is incorporated. The [recipe](kernel/README.md#finite-compiled-target) regenerates the snapshot and checks its loaded bytes and symbols against the actual measured release; signing keys and compiler products remain in the native build lane.

**Staged signature streams.** [firmware/crypto/target/](firmware/crypto/target/) publishes the contained compiler's five `-S` streams for the authored [signature_target.c](firmware/crypto/signature_target.c), one per signature interface, so a hosted runner without the compiler executes M7.1f's target campaign. Each file is a three-line generated header followed by the stream's exact bytes. The selected compiler's licence was re-read for this use. Every call target in each inspected stream is a function that stream defines from the authored Keccak, SLH-DSA, ML-DSA and adapter C; no compiler source, runtime helper or library body is present. The manifest records the compiler build's revision and digests, while the compiler, its configuration and its build tree remain external. [The crypto README](firmware/crypto/README.md#staged-target-streams) owns the staging recipe.

#### Vélus

`INRIA/velus/LICENSE` is the Inria Non-Commercial License Agreement for the Vélus verified Lustre compiler. Vélus also includes a modified CompCert as its own submodule. The recorded clauses are:

- **Section 2:** revocable, nonexclusive, nontransferable, royalty-free worldwide use for educational, research, or evaluation purposes; derivative works are limited to academic, non-commercial research. The definition includes modifications, enhancements, and works derived from or based on the software.
- **Section 3:** use connected with commercial gain for the user or others is excluded. This restriction applies to each use, regardless of the project's general purpose.
- **Section 4:** distributed software and derivatives must retain the same terms; additional rights cannot be granted.
- **Section 7:** noncompliance immediately terminates the license without notice and requires discontinuing use and returning or destroying copies.

CompCert agreements do not extend to Vélus. Any commercial route must address both grants separately. If the project instead authors the control-plane compiler, the plan's existing Gallina state-machine reference model provides a starting point.

**Contained supervisor route evaluation.** M6.1b-i reads `LICENSE` at Vélus
`27ba860c2624ba232816591290c6c119b9ead88a` and its CompCert gitlink
`22c33b91d42c7df986c97b13b6cd630866a56494` before building the selected producer.
The [trial receipt](components/supervisor/route/result.json.archive.gz) binds both license hashes and
the private toolchain. This finite research/evaluation use emits printed Clight
for the authored supervisor node; the accepted purecap frontend refuses that
unchanged exchange. Upstream source, binaries and generated trial products
remain in the contained worktrees and native output lanes. The tracked node,
oracle and probe are authored here; no upstream implementation is incorporated
or redistributed.

**Contained exchange normalization trial.** M6.1b-iii re-reads both selected
license files before running the retained producer, by its implementer's
attestation; Sections 2, 3, 4 and 7 read as recorded above, and the license and
binary hashes match M6.1b-i's receipt. The
[exchange result](components/supervisor/route/exchange-result.json.archive.gz) binds them. This
finite research/evaluation use re-emits the node's printed Clight and emits an
authored control program's. An authored normalizer removes the `_Alignas(8)`
groups C11 forbids from that text, and the accepted purecap frontend then
refuses the node at Clight `switch` typing, so the trial fails at its fourth
check. The normalizer, control program, generator and comparison are authored
here and copy no Vélus or CompCert source. Printed Clight, drivers and the
other Vélus and compiler products stay in the native output lane, and the
checkout records their hashes. It retains JSON receipts: the trial's
`compiler-diff` reports, which quote the contained compiler's diagnostics as
M6.1b-i's receipt does, and the records of the authored normalizer, token
comparison, reference check and post-trial tool equivalence run. The reading
behind F-476 took `-lib`'s handling from the retained source in place and
copied none of it.

**Contained switch rewrite trial.** M6.1b-iv re-reads both selected license files
as timestamped, hashed stages that print each file in full, once before
authoring-time runs of the retained producer and once at provisioning; Sections
2, 3, 4 and 7 read as recorded above, and the license and binary hashes match
M6.1b-i's receipt. The [switch result](components/supervisor/route/switch-result.json.archive.gz) binds
them. This finite research/evaluation use re-emits the node's printed Clight and
M6.1b-iii's control program's, and emits an authored switch control program's.
An authored rewrite lowers the five declared `switch` shapes of that text, after
the normalizer's erasure, to `if` chains; the accepted purecap compiler then
compiles the node and the control program, and both agree with their expected
answers on target, so the trial passes. It composes no compiler theorem and
re-accepts nothing bound to the accepted compiler. The rewrite, its comparison,
the probe splitter, the control program, its generator and the orchestration are
authored here and copy no Vélus or CompCert source. The declared shapes and the
two source hashes come from reading Vélus's Obc-to-Clight translation site and
the Clight printer in the retained tree, copying none of it. Printed and
rewritten Clight, drivers, images and the other Vélus and compiler products stay
in the native output lane, and the checkout records their hashes. It retains JSON
receipts: the trial's `compiler-diff` reports, which quote the contained
compiler's diagnostics as M6.1b-i's receipt does, and the stage records and the
records of the authored rewrite, comparison, splitter and generator.

#### seL4

The seL4 proof repository assigns `GPL-2.0-only` to `spec/` and `proof/`, and `BSD-2-Clause` to `lib/` and `tools/`. The executable-specification objects considered for translation are in the GPL-covered directories. Translating them into Gallina would not remove their derivative-work obligations.

The recorded decision declines that route because GPL-2.0-only material cannot be redistributed under the project's Apache-2.0 terms. The seL4 syscall exception concerns user code invoking the kernel; it does not cover code derived from the kernel specification. The project therefore authors its Gallina kernel objects from the design.

### The Coq hardware DSLs

The later RTL route considers **Kami (MIT)** and **Kôika (LGPL-2.1)**. Authoring Coq modules that import an LGPL hardware library raises a licensing question for the design itself, beyond the external-tool cases above.

Kôika's repository supplies the LGPL-2.1 text without per-file notices resolving `LGPL-2.1-only` versus `LGPL-2.1-or-later`. That scope remains unresolved. The [implementation plan](PLAN.md) records the required preference review when this route opens after the co-simulation gate.

### Source-level C-refinement foundations

[Q35e's qualification](docs/assurance/c-refinement-foundation-qualification.md) read these terms on 2026-09-29 at the revisions it built or simulated, in private guest switches; its two receipts bind each license file read here by path and SHA-256, and name each revision, the implementer's by commit string and the repair's as read from its checkout. No source, generated file or built library from any of them is tracked or redistributed here; the clients that record shows are this repository's own text. [The VST record](#vst) holds VST's readings.

**Q35j private statement check, 2026-10-10.** [The C-semantics bridge record](docs/assurance/c-semantics-bridge.md) reads the actual licence files of the contained compiler at `1cd36c710967e89db21da08f237ffca78843b883`, VST 2.17's bundled CompCert 3.17 subset and Flocq 4.2.2, binding their identities and hashes. Both CompCert instruments offer the selected Clight/common/lib files under LGPL-2.1-or-later or INRIA non-commercial terms; the full contained snapshot remains under M1.1a's private containment. VST's distribution has BSD-2-Clause terms with CompCert exceptions; Flocq's source elects LGPL-3.0-or-later. Separate Stock/Contained logical namespaces and a private Coq 8.20.1 check install nothing into the proof switch. Only authored statement/instrument sources and small records are distributed here, with no upstream source, compiled library or switch. `clightgen` licence and actual producer correspondence remain F-489's separate prerequisite.

#### RefinedC

`LICENSE` at `2e89846baeaa7f65cbe17e3ae7297a8ed5b4feca`, SHA-256 `9f12b4d76683118c79a24bd853b5477eed4a1aa1c20d884e07474900331ece74`, distributes every file "except as noted otherwise" under BSD-3-Clause, copyright RefinedC developers and contributors; the `coq-lithium` and `refinedc` packages declare the same. RefinedC's README names its Cerberus pin and `coq-lithium.opam` its Iris pin, whose development package names the stdpp pin; each carries its own terms:

- **Iris** at `b3495ef9f0805b0dc7c1b1abbdc8cf473ede121b`, the revision the Iris development repository's package `rocq-iris.dev.2026-09-10.3.b3495ef9` names at that repository's `6d518ba8346641684d9842fe4d1bba4d73293c93`: `LICENSE`, SHA-256 `b8db39b9a49ba7a283437f8b63d35903ad7169f824af10763e9b4cb6ddf70486`, puts the source under BSD-3-Clause in `LICENSE-CODE`, SHA-256 `33a506f1d35644a275cd3e04045d67e87087ae700a6ccd9e7d468f9525a38f71`, copyright Iris developers and contributors, and `docs/` and `tex/` under CC-BY-4.0 in `LICENSE-DOCS`, SHA-256 `68391acad70d88fe498384dd67da5b07ad151ae45b496031daef5fcd9f3ed3bb`.
- **stdpp** at `c3186aad493872e3a9774ac0b42ca2f591b05835`: `LICENSE`, SHA-256 `bc4fe79f9b7f78bc6e4e61e1f7c430b1e413b82de4aacb9355ade5e43bad2a69`, BSD-3-Clause, copyright std++ developers and contributors.
- **Cerberus** at `f11e6b335a687c1b77539f7e5695607d09dfc3ea`: `LICENSE`, SHA-256 `34bd71b8bf0195d11c52441ce31ba288e42772ad8ccbd5aa629d69239bab3cbb`, makes it available under BSD-2-Clause apart from the exceptions its `THIRD_PARTY_FILES.md`, SHA-256 `4a0627e2790a72c0f749453b426253125ee09230131860fd1c3b61a3dfe67c09`, lists, among them `GPL 2.0+` model files under `runtime/bmc/`, BSD-4-Clause headers in its libc fragment and ISC SibylFS. Only RefinedC's frontend links Cerberus, and no generated Rocq file incorporates it. The `refinedc` package installs that frontend together with the `caesium` and `refinedc` theories, so installing the theories through it also installs `cerberus-lib` and its OCaml closure, whose licenses beyond Cerberus's were not read.

The Rocq libraries also include `coq-record-update` 0.3.6, which Lithium requires: `LICENSE`, SHA-256 `86bc18f7c5d1a7d65fc58b5cdbb31bd965f3815efe83e8556c1a875270678ae4`, MIT, copyright 2020 Tej Chajed. They also include `rocq-elpi` 3.5.1, which Iris's development pin requires, and the `elpi` 3.7.3 it builds on, whose `LICENSE` files, SHA-256 `9b872a8a070b8ad329c4bd380fb1bf0000f564c75023ec8e1e6803f15364b9e9` and `1bfeed51073f60ff2c38d3a764134c16f53014c3812788c42f08f57fea7ee448`, are each the GNU LGPL version 2.1 text; their opam metadata declares `LGPL-2.1-or-later`, and the readings of those two are of the license files and that metadata alone. None of these Rocq libraries is under a non-commercial term, and no CompCert is installed.

#### CN

`LICENSE` at `10c586baf01f75d0a3209c83d8e622a9d62fb7c8`, SHA-256 `6f199c412a947cc3c6e80f0cd6a2f879181a79dbc38b79ee1d4d93d9f2badb36`, makes CN available under BSD-2-Clause apart from the exceptions in `THIRD_PARTY_FILES.md`, SHA-256 `ea8ef089c33f8d5f9df0777a47d8408baaebef1ab6bf237834dbff2e47b2bd92`, which lists two MIT runtime files by Ben Hoyt; `cn.opam` and `cn-coq.opam` declare `BSD-2-Clause`. The Cerberus revision `cn.opam` pins, `c8c085d4714ae17095b2e1202fa33c5545d98df1`, carries a `LICENSE` and a `THIRD_PARTY_FILES.md` byte-identical to RefinedC's pin's. `cn-coq` also depends on `coq-ext-lib` and on `coq-struct-tact`, which no repository registered here carries. The qualification pinned the latter from its upstream, StructTact at `97268e11564c8fe59aa72b062478458d7aa53e9d`, whose `LICENSE`, SHA-256 `328fb4340b467642dd615945147e53401f835dd2b19242cac9dfa59befbdde23`, is BSD-2-Clause, copyright 2014-2020 the Verdi Team. `coq-ext-lib` 0.13.1's terms were not read at its license file; its opam metadata declares `BSD-2-Clause`. Nothing from CN's closure was installed.

### Start-froms read and declined

The 2026-08-29 review records these references without adding gitlinks:

**StkTokens.** The register adopts its linear and affine stack discipline as a design reference. The POPL 2019 technical report supplies proofs and detail but no published Coq mechanization to pin. `logsem/cerise-stack` concerns uninitialized-capability revocation and is not a named milestone input. No artifact is copied.

**CHERI Alliance Sail.** `CHERI-Alliance/sail-cheri-riscv` was archived in April 2025; its README directs readers to the organization's `sail-riscv` branch. The archived `LICENCE` is BSD-2-Clause, copyright 2017-2023 the CHERI-RISC-V Sail authors, Google, and Microsoft. [The version matrix](docs/hardware/cheri-version-matrix.md) treats this line as external evidence for a conditional RVY review. The required `make riscv_coq_build` target and property-repository reference are already documented by the pinned oracle, so this route requires no additional pin.

**Rocq-native NTT.** The February 2026 Zenodo deposit supplies a README and an archive containing a patch and source directory for commit `af03839247c545987c20e99342ab2bbfcd517863` of `mit-plv/fiat-crypto`. The deposit, README, and record state no license. Its author's personal fork has older NTT branches under Fiat-Crypto's `MIT OR Apache-2.0 OR BSD-1-Clause` election, but their relationship to the published artifact and the grant's scope over contributed files remain unresolved. The project reads the artifact without pinning, copying, vendoring, or extracting it. The broader review of first-party licensing statements remains due as recorded [above](#behavioral-oracles).

### Formal front-end candidate

The [standalone R2 trial](docs/assurance/rtl-cosimulation-harness.md#formal-front-end-candidate)
uses `libexec/yosys` from [OSS CAD Suite 2026-12-23](https://github.com/YosysHQ/oss-cad-suite-build/releases/tag/2026-12-23).
The Linux ARM64 archive `oss-cad-suite-linux-arm64-20261223.tgz` has SHA-256
`6edb727b91c4912fa398eb7acec66c9f0b8c7d8cb80f0644652d6f251aa54dac`.
The [driver](tools/vos/cli/testrig.py#cmd_bmc_frontend) checks the extracted
executable by digest. This binary contains Yosys
`9e486d9dca32e78fdff03e4fd227859af8165ae9`, sv-elab
`3f267e5e86bf843369d298fb36d8e35e671aa83b` and slang `12.1.0+42710c788`.

The archive's `license/LICENSE.yosys` supplies the ISC terms for Yosys
and sv-elab, the MIT terms for slang, fmt and MiniSat, and the notices for
the remaining bundled components. Keep those notices with the binary. This
development check uses Yosys's built-in SAT pass on an authored fixture.
FreeHold redistributes no suite files and installs no solver. Qualifying
the core still requires reviewing the selected formal toolchain and solver.

### RV64 encoding data

The optional [standard RV64 checks](docs/assurance/encoding-validation.md#standard-rv64-controls)
read instruction YAML from the [riscv-udb 0.1.0a0 wheel](https://pypi.org/project/riscv-udb/0.1.0a0/#files)
as data. The [reader](tools/vos/bmc_udb.py) pins its SHA-256 and the member set.
The wheel's `NOTICE`, `REUSE.toml`, `LICENSE-BSD-3-Clause-Clear.txt` and the
selected files' headers identify Qualcomm Technologies and BSD-3-Clause-Clear
terms, which grant no patent license. The wheel also includes CC BY 4.0
material outside this selection. No wheel, data files or Python modules are
installed or redistributed. The [ACT4 test plan](https://riscv.github.io/riscv-arch-test/ctp.html)
informs the authored register cases. No ACT4 source or fixtures are copied.

### Proof assistance design references

The [portable proof workflow](docs/assurance/proof-assistance.md) adopts local
example retrieval and bounded repair as concepts. Its command, schema, tests and
instructions are authored here under the existing path-based licenses. No source,
prompt, model weight or configuration is copied from the references below, and
this delivery installs none of their packages. These immutable readings are
provenance references, not fetched dependencies or gitlinks.

| Reference | Selected reading | Use and disposition |
| --- | --- | --- |
| RocqStar paper | [arXiv 2505.22846v2](https://arxiv.org/html/2505.22846v2) | Proof-example retrieval and failure-driven replanning inform the workflow; no trained ranker, dataset or benchmark result is incorporated. |
| LLM4Rocq workflow | [rocq-skills at 11cbe880](https://github.com/LLM4Rocq/rocq-skills/tree/11cbe8807e6e572530bd56905e65b6861ec47dd3) | Plan, checkpoint, review and bounded retry are design references; no skill or prompt file is installed or copied. |
| Pytanque | [4092b123](https://github.com/LLM4Rocq/pytanque/tree/4092b1238b56468fdc1b3d100e078791c9690fd4) | Its Apache-2.0 license was read at this revision. The existing Q19a protocol probe is retained as evidence; no Pytanque runtime is added by this delivery. |
| LLM4Rocq MCP | [6983113d](https://github.com/LLM4Rocq/rocq-mcp/tree/6983113d0844c0b7f987c79dab13988445109bfb) | Its Apache-2.0 license was read. External dependency rebuild freshness and its general axiom classification prevent using it as this repository's acceptance gate. No server is incorporated. |
| JetBrains RocqStar implementation | [86963328](https://github.com/JetBrains-Research/rocqstar-agentic-system/tree/86963328445680671dfb6afbb5432e674fee92aa) | The server's LGPL-2.1 license was read; no license was located for the agent subtree in the inspected tree. No implementation is copied. Any later copying requires the selected files' actual grant and dependency review. |
| Putnam 2025 Rocq report | [arXiv 2603.20405v2](https://arxiv.org/html/2603.20405v2) | Its invalid-proof categories (section 2.2) and its module-sandbox verifier's false negatives (sections 2.1 and 4.1) motivate the statement freeze's frozen-reading comparison. Only the paper was read; no tool, prompt or code is incorporated. |
| MCP Market's Rocq server | [angrysky56/mcp-rocq at ef9e9a1e](https://github.com/angrysky56/mcp-rocq/tree/ef9e9a1e469ca9630dddf90d0a81b54911d6ce6b) | Its MIT license and implementation were read. The documented integration issues and proof-state handling defect make it an unsuitable starting dependency for this delivery. No code is incorporated. |
| LLM2Ltac | [May 2026 paper](https://arxiv.org/abs/2605.08694v1) and [March 2026 artifact description](https://zenodo.org/records/19247023) | Reusable symbolic tactics motivate searching authored local Ltac definitions and replaying them on distinct clients. Only the paper and artifact description are read; no implementation, dataset or mined tactics are incorporated. |
| Quarry | [July 2026 paper revision](https://arxiv.org/abs/2606.17981v2) | Bounded sublemma decomposition is a workflow reference. No SerAPI, CoqHammer, learned ranking model or temporary-admission mechanism is installed or copied. |
| rocq-mcp-evolve | [September 2026 paper](https://arxiv.org/abs/2609.39544v1), [source at 13b81bd7](https://github.com/LLM4Rocq/rocq-mcp-evolve/tree/13b81bd78084409ccf87aed3605586ab405132ff) | Its Apache-2.0 LICENSE and package metadata were read. The declared Rocq runtime range excludes the locked prover; no server is installed or copied. Explicit closure and rollback are adopted as workflow ideas, with the existing gates unchanged. |

Any future live adapter must re-read the selected revision's own grants, preserve
required notices if source is copied, and record actual installation/distribution
and the pinned dependency closure here. A permissive grant does not qualify a
protocol, cache or assumption policy.

### Sail agent assistance references

The [portable Sail workflow](docs/assurance/sail-assistance.md) exposes the existing
compiler documentation bundle and adapts the repository's bounded repair workflow.
Its Python, schemas, Rust driver and instructions are authored here under the
path-based licenses. Context, journals and MCP use the existing Python environment.
Explicit optional commands fetch/build native tools into an isolated lane; no new
gitlink, agent SDK or model account is introduced. The acceptance compiler and
curated model retain their existing pins. Selected licenses and notices below were
read on 2026-09-21 before incorporation, and the locked Sail's again at 0.20.3 on
2026-09-29, byte-identical to 0.20.2's. Rows whose selection moved on 2026-09-29
state that re-reading. The tracked Sail dependency-refresh patch
and its verbatim notice have an explicit BSD-2-Clause entry in the
[copyright map](COPYRIGHT.md#the-map).

| Reference | Selected reading and license instrument | Disposition |
| --- | --- | --- |
| Locked Sail 0.20.3 | [3df54034 LICENSE](https://github.com/rems-project/sail/blob/3df54034910b31a1e00d948ee965b2e9603d68e0/LICENSE), BSD-2-Clause with its stated third-party exceptions | Consume the already tracked documentation bundle through the existing reader; no emitter code is copied, except the context lines of Q35g's diff to the Rocq backend, held as retained evidence under BSD-2-Clause, as [the licensing map](COPYRIGHT.md#the-map) states. |
| Optional Sail builds and native LSP | The locked row's 0.20.3 release archive (`sail-0.20.3.tbz`, the archive its opam package builds from); in that archive the `THIRD_PARTY_FILES.md` BSD-3-Clause/MIT exceptions and the BSD-2-Clause `src/sail_lsp` source headers were re-read on 2026-09-29, and its LICENSE is byte-identical to the tracked `tools/sail-lsp/SAIL-LICENSE.md` | Optional isolated LSP/Libsail and Isla-plugin builds from that archive. The tracked `tools/sail-lsp/dependency-refresh.patch` retains BSD-2-Clause context and offers its modifications on the same terms, with upstream notice beside it. Acceptance Sail is unchanged. |
| Historical upstream C++ recipe reading | [8890da78 LICENCE](https://github.com/riscv/sail-riscv/blob/8890da780108672e05cf87b6d119bf6a76113fbf/LICENCE), BSD-2-Clause with its dependency exclusions | Historical source-module and C++ generation-recipe assessment; no live build recipe selects this revision. |
| Modular SAIL experiment | [aa8cb46a LICENCE](https://github.com/imec-csa/sail-riscv/blob/aa8cb46a9284b30b537bcd803cd163d5517f2e2e/LICENCE), BSD-2-Clause with its stated exclusions; [paper v1](https://arxiv.org/abs/2507.12471v1) | Adapt the separate-compilation concept to generated C++ using libclang ranges and authored CMake/static-library tooling. The paper is a research reference, not a software license. No fork scripts, patches or loader code are copied. |
| Isla | [e9b5d945 LICENSE](https://github.com/rems-project/isla/blob/e9b5d945394277656593a0d429466d7fa0a2b4b3/LICENSE), BSD-2-Clause; third-party exception inventory and the changed plugin and SMT sources' BSD-2-Clause headers read there on 2026-09-29 | Optional standalone symbolic executor built with a tracked lock override, Cargo-generated from its upstream Cargo.lock with reviewed package-version and checksum overrides, preserving the upstream package graph. Cat code has CeCILL-B/BSD-3-Clause notices; unused litmus and web paths have separate LGPL/CeCILL-B and MIT terms. No upstream source is tracked here. |
| Islaris and isla-lang qualification | Islaris [c978e10f LICENSE](https://github.com/rems-project/islaris/blob/c978e10f50db5c40f0fdf113f5f76a779782c6f9/LICENSE) and isla-lang [bda86c9f LICENSE](https://github.com/rems-project/isla-lang/blob/bda86c9f0bd28bbaa2481f50ddc986ede342805a/LICENSE), BSD-2-Clause, read at these sources on 2026-10-10; Islaris opam metadata instead labels BSD-3-Clause, so the source instrument governs this reading | Lane-local source/build qualification only, with the exact failure, notices and file identities in [the machine-logic record](docs/assurance/machine-logic-breakdown.md). No source incorporation, gitlink, shared installation or redistribution of their code. |
| Q35m source compatibility references | RefinedC/Lithium `7945a29d1647970709a9b5ad2ffc53c757e130cc`, exact Islaris pin, and RecordUpdate `50e45e9f4ed52840427c3bfddc9037a645d9bf19`, v0.3.3; actual root BSD-3-Clause and MIT licence texts read on 2026-10-10, with hashes and source links in [the dependency trial](docs/assurance/machine-logic-dependency-trial.md) | Native private-prefix qualification only, selecting Lithium theories. RefinedC frontend, Caesium and Linux examples are unused. No source/package/switch incorporation or upstream code, patch or licence redistribution; future carriage re-reads its exact closure separately. |
| RecordUpdate notation continuation | [Merge source `e0dc9f89` LICENSE](https://github.com/tchajed/coq-record-update/blob/e0dc9f89edabd9f43370fcf29252aaf5dd391c84/LICENSE), MIT, copyright 2020 Tej Chajed, SHA-256 `86bc18f7c5d1a7d65fc58b5cdbb31bd965f3815efe83e8556c1a875270678ae4`, read on 2026-11-25 | [Private opam installation and strict notation replay](docs/assurance/machine-logic-dependency-trial.md#recordupdate-through-opam) for the frozen machine-logic client comparison. Evaluation only. |
| Iris 4.5.0 qualification | [b909adcc LICENSE](https://gitlab.mpi-sws.org/iris/iris/-/blob/b909adcc698a6c38f4c3b2645936bdd0d870d412/LICENSE), BSD-3-Clause for source and CC-BY-4.0 for documentation, read at the selected source on 2026-10-10 | Lane-local build and standalone strict import/assumption/kernel probe only; [the machine-logic record](docs/assurance/machine-logic-breakdown.md) binds release metadata, source identities and the scope limit. No Iris source or documentation is copied into this tree and no shared switch is changed. |
| Isla test generation | [ee2d7efc LICENSE](https://github.com/rems-project/isla-testgen/blob/ee2d7efcec993fdb364bd74788b4fd39e857d151/LICENSE), BSD-2-Clause; its Isla submodule [bcc7ee84 LICENSE](https://github.com/rems-project/isla/blob/bcc7ee8463a8fed5911ccf7167da5a82f7b5e4db/LICENSE) also read | Optional library executor behind the authored helper-level driver. Its separate Isla revision is preserved; driver dependencies are recorded in the tracked Cargo.lock. No RV64 instruction target or upstream testgen source is copied. |
| OCaml LSP/JSON-RPC 1.28.1 | [ocaml-lsp LICENSE.md](https://github.com/ocaml/ocaml-lsp/blob/1.28.1/LICENSE.md), ISC, read from the pinned archive on 2026-11-08 | Optional protocol libraries built in the private LSP prefix, without changing the shared opam switch. |
| topkg 1.1.1 and uutf 1.0.4 | Their selected release license texts, ISC; topkg's read from the 1.1.1 archive on 2026-09-29 | Optional LSP build dependencies, built in the same private prefix. |
| ppx_yojson_conv_lib v0.17.0 | Selected release `LICENSE.md`, MIT | Optional LSP JSON support; source/archive hashes are recorded by its build recipe. |
| Rust 1.101.0 and SHA2 | Rust core license texts (`COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`), read in the 1.101.0 component archives on 2026-12-24, and sha2 0.8.2 license texts; MIT OR Apache-2.0. Cargo's `LICENSE-THIRD-PARTY` in the same archives (SHA-256 `cbc759b1f17a2ac38fe3eb9e9563b1a08ba0f900611c49faaf68b46907b6d898`) lists the terms of libraries linked into the Cargo binary, including OpenSSL, libgit2 (GPL-2.0 with its linking exception), libssh2 and libcurl; they govern that tool binary, not its build outputs. The rustc archives, whose notice files are byte-identical for both targets, were read on 2026-12-24. The compiler links the LLVM 23.1 library the archive ships (`lib/libLLVM.so.23.1-rust-1.101.0-stable`), which `share/doc/rust/COPYRIGHT.html` (SHA-256 `52bbaa39ec86b32565e411ba7240111acc0a48c4fc38037bcc1776e500f8f7d3`) lists as Apache-2.0 WITH LLVM-exception AND NCSA; that governs the compiler binary. `share/doc/rust/COPYRIGHT-library.html` (SHA-256 `6ff267b906703be75054cd9148037ad347f3afa78f189108e60bd9933a0e3766`) gives the standard library's terms, Apache-2.0 OR MIT with Unicode-3.0 and BSD-2-Clause file exceptions, and the notices of the out-of-tree crates used to build it; the standard-library parts linked into a build output carry those notices | Optional lane-local Rust build tool, installed from the component archives the [shared Rust pin](tools/rust-toolchain.json) fixes for these tools and the [idealloc candidate build](#optional-static-memory-research-tools), and authored-driver dependency. Locked transitive Cargo sources remain native build inputs, not tracked source or normal host-gate prerequisites. Distribution of a resulting executable must retain the applicable dependency notices, including those `COPYRIGHT-library.html` lists for the standard-library parts linked into it. |
| LLVM libclang 21.1.8 | Installed `libclang1-21` 21.1.8-6ubuntu1 copyright and [release license](https://github.com/llvm/llvm-project/blob/2078da43e25a4623cab2d0d60decddf709aaea28/LICENSE.TXT); Apache-2.0 WITH LLVM-exception with its separately licensed third-party/legacy notices | Optional system-provided compiler AST API called through standard-library ctypes, separate from the compiler-development gitlink. No LLVM source or binary is redistributed in this tree. Exact selected tool/library bytes enter the qualification receipt. |

The [qualified QuickChick switch](tools/opam/README.md#rocq-dependency-refresh)
selects [QuickChick 2.2.1](https://github.com/QuickChick/QuickChick/blob/6c5777252afba58405cbf755c44d3c36cbe071a0/LICENSE)
and [Rocq Simple IO 1.12.0](https://github.com/Lysxia/rocq-simple-io/blob/13c0c18362fbbf60089d71d6fc6e88d1045df5b3/LICENSE).
Their MIT license texts match the previous pins byte for byte.
The published QuickChick archive matches opam's SHA-512 and has SHA-256
`3de6ede2b05dd720fe414286d2c2284fa53ba8e37a710abe0095932f6d840e2e`.
Its license SHA-256 is `6010f188d0030246256c850749c34754b1014a5171316173258530d515965031`.
Rocq Simple IO's license SHA-256 is
`1b4f292e1d0dd5bc383a146f9234f382f8bf7533b56d26af0ed37046d07fd69d`,
with an opam-verified archive SHA-256 of
`7ae38c3a99b2c2bd4e29a5bd7b3159d2a66416bcbc11afd7c555543dcaa05d4e`.
These packages are inputs to the hosted test switch. Their source and outputs
stay in the build environment.

The [default opam repository COPYING](https://github.com/ocaml/opam-repository/blob/1fe9e288c5c3fbd89a8905c750758d4cdda6ac06/COPYING)
and [Rocq released repository LICENSE](https://github.com/rocq-prover/opam/blob/39ff49be3a18fbb4e1b482004f793b3d7c026a0d/released/LICENSE)
reviewed on 2026-12-31 retain the CC0-1.0 and MIT terms respectively.
Both instruments match the previously selected files byte for byte. The
reviewed archives supply metadata to private Guest CI switches.

The [CertiRocq and QuickChick trials](tools/opam/README.md#rocq-dependency-refresh) select
[Elpi 4.1.4](https://github.com/LPCIC/elpi/releases/tag/v4.1.4), archive SHA-256
`c9083b98e5d22cd3f467547b27cb4f7e1ac7a338ac6286ebca2bb2b5b0772bff`.
On 2026-12-31 the archive matched its opam checksum. Its LGPL-2.1-or-later
`LICENSE` and the file-specific notices below match 4.1.3. It stays in the
private build environment.

The 2026-12-24 review verified these release archives against their opam
checksums for the private toolchain builds. No source or binary is redistributed.

- [Rocq 9.3.1](https://github.com/rocq-prover/rocq/releases/tag/V9.3.1), archive SHA-256 `2faee603cb93d283558ece301961d06ded0cb60cdb27d312b18e03d7002f53c3`. Its `LICENSE` and `CREDITS` match blobs `27950e8d20578abb2b348618feb28f0426638820` and `4f1071612d5b8de3099fa65487da6df223ee2854`. The prover uses LGPL-2.1-only. The separately licensed reference manual stays outside these builds.
- [csexp 1.6.0](https://github.com/ocaml-dune/csexp/releases/tag/1.6.0), archive SHA-256 `83cd85f3af9d37d2da68205cf5ead34f347ce4518cc50705913fa844b24502a5`. Its MIT `LICENSE.md` credits Jane Street Group, LLC, 2016, and matches Dune 3.25.0's license below.
- [Rocq-Elpi 3.8.0](https://github.com/LPCIC/coq-elpi/releases/tag/v3.8.0), archive SHA-256 `5c386e952e931ab94300591c3b94fc98897f25fc6e38fff5ea228fc944f253cd`. Its `LICENSE` matches 3.7.0 below and the package declares LGPL-2.1-or-later.
- [Elpi 4.1.3](https://github.com/LPCIC/elpi/releases/tag/v4.1.3), archive SHA-256 `bb505d6d1f0d5a1d8d7167bcfac54f8a6f691ad09aef168c8da840cecff56699`. Its `LICENSE` matches 4.1.1 below. The same file-specific notices apply to the Patricia maps, trie and sequence implementation.

The 2026-11-08 and 2026-11-27 reviews read the checksum-verified candidate
release archives below, each matching its published opam checksum (recorded in
[the 2026-11-27 refresh ledger](docs/implementation/evidence/rocq-dependency-refresh-20261127.json)):

- `ocaml_intrinsics_kernel.v0.17.3` (archive SHA-256 `2a967316c51b0f3fec37f42f43b362d87d9ae536ce98e0e921a65c8bbc83cd85`): `LICENSE.md` is MIT, copyright 2020–2024 Jane Street Group, LLC, SHA-256 `1a28723500e43570896146ec235d4b11f70987ab4ef665a273b60207ebc73eea`.
- `dune.3.25.0` (archive SHA-256 `1d706779fa8405769a1ae667e4baaf4220ed87ec9d8be9d4fea0cf75bd79013b`): `LICENSE.md` is MIT, byte-identical to `3.24.2`, SHA-256 `7a9971a9f7b19a18568a7a2758573a989830947969506f5a59b657bbfc17abca`.
- `rocq-elpi.3.7.0` (archive SHA-256 `56c8279b16fdc01d972aab28bbe672a3c93067d497cde98884d8305ea65a6a5a`): `LICENSE` is `LGPL-2.1-or-later`, byte-identical to `3.5.1`, SHA-256 `9b872a8a070b8ad329c4bd380fb1bf0000f564c75023ec8e1e6803f15364b9e9`.
- `elpi.4.1.1` (archive SHA-256 `07cdb4d333e627e57644ee45e43edfaa4a201d21efafd8922e8e5e0d4649fb68`): `LICENSE` is `LGPL-2.1-or-later`, SHA-256 `2403020ec1fa1ada91cdffb14cc48251088c20e4d2cd4c70081c0f1d0fb10e30` (removing the duplicate LGPL-2.1 text present in 3.7.3); `src/runtime/ptmap.ml` and `.mli` retain `LGPL-2.1` with linking exception, `src/runtime/discrimination_tree.ml` retains its `LGPL-2.0` `Trie` module notice, and `src/runtime/bl.ml` carries `LGPL-2.1-or-later`.
- `rocq-hierarchy-builder.1.10.4` (archive SHA-256 `3c2aef7e13c548190c4a36d2e155dcaa3bd82acb9fe8c99ca98210d76484bc3d`): `LICENSE` is MIT, byte-identical to `1.10.3`, SHA-256 `f9c4c77baa3828004ee54b8a4f2db2e88ed44a6237a493965bf551fac0fcb62d`.
- `cmdliner.2.1.2` (archive SHA-256 `8395e62005624c31c9f72d0e6884d5c96fec6bf2c5e8de8bf7e84b75d6628b9d`): `LICENSE.md` is ISC, byte-identical to `2.1.1`, SHA-256 `deb8445a08c3a4fe46462e3b58f863782476d45bc762ca386a4c74bc01ef02c8`.
- `ocaml-version.4.1.6` (archive SHA-256 `da7530e7debf782d3d337014bdc2d3f27690e769141a4bebaea203f4b157c99f`): `LICENSE.md` is ISC, byte-identical to `4.1.4` and `4.1.5`, SHA-256 `ff39345135a4aa7cf87c00045bd0929131e1ebbfe7e1a8f35d3c79bdb3c5fed8`.
- `ocaml-base-compiler.4.14.5` (archive SHA-256 `608c30e5b97fc4568741db8e5e674a5a081ef08a3c4d17172deb1dc6c8825037`): `LICENSE` is `LGPL-2.1-or-later WITH OCaml-LGPL-linking-exception`, byte-identical to `4.14.4`, SHA-256 `65f47d3bf5a921011ac7fa30f23d54f9dffbe7683921eeb116d5ce8dc26ff0c1`, and `runtime/caml/mlvalues.h` retains the `Hd_val` macro.
- `rocq-equations.1.3.2+9.3` (archive SHA-256 `6365789af331b4b87fd2348bff93144baaa4faf43906388dc0706bf8223c89f7`): `LICENSE` is `LGPL-2.1-only`, byte-identical to `1.3.1+9.1`, SHA-256 `d4594b82f4d50840df6a7e9d14132a8c0a3cc05d0ac46d15310a264a1f75447e`.

Their intended use is in the private QuickChick, CertiRocq, proof and contained-compiler
build closures; no upstream source or executable is distributed. These readings
permit the candidate uses and supply no build or snapshot-adoption verdict.

<a id="rocq-trial-inputs"></a>

**Rocq trial inputs.** The [isolated examples](docs/assurance/proof-reuse/rocq-trials.md)
use private build outputs and the reviewed Equations archive above.
The [checker comparison](docs/assurance/proof-reuse/languages.md#checker-and-conversion-candidates)
uses source readings only. No upstream source, generated OCaml, plugin or
compiled proof from these trials is redistributed or installed in a shared
switch. The 2026-12-27 readings cover the named files at the linked revisions.

| Input | Terms and license file SHA-256 | Use |
| --- | --- | --- |
| [Rocq Bottom 0.2.1](https://github.com/gammalphi/rocq-bottom/tree/91363ac626d9872a2e786aa840fada3fe560d4a0) | [LGPL 2.1 text](https://github.com/gammalphi/rocq-bottom/blob/91363ac626d9872a2e786aa840fada3fe560d4a0/LICENSE) `20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331` | Interval theorem and upstream OCaml transfer functions |
| [rocq-partial v0.2](https://github.com/TheoWinterhalter/rocq-partial/tree/a75b3bd9d45d846775ca505f66c979e6b509c364) | [MIT](https://github.com/TheoWinterhalter/rocq-partial/blob/a75b3bd9d45d846775ca505f66c979e6b509c364/LICENSE) `3bf2838b31f15cdf525388a05db5f0a208f47d49390452dcb97decf0e9f56119` | Recursive inference example and extraction |
| [Rocq4All](https://github.com/MetaRocq/Rocq4All/tree/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f) | [MIT](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/LICENSE) `310ccd944e4d5aa1a024ec1a4a1a182492aa2b4d1e540c0158cb7d60b1a1f437`. The [adapted partial library](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/utils/partial/LICENSE) carries the same MIT notice as rocq-partial above. | Checker and export theorem reading |
| [VMC](https://github.com/gares/vmc/tree/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9) | [LGPL-2.1-or-later](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/README.md#license), [license text](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/LICENSE) `d4594b82f4d50840df6a7e9d14132a8c0a3cc05d0ac46d15310a264a1f75447e`. The C sources in `c/src/` retain LGPL-2.1-only. `theories/Test/Cf001.v` retains [CeCILL-B](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/theories/Test/LICENSE.CeCILL-B) `259d05b00bedee14532a2c6834a0a81cda967d2ccb1cb5e16c1caad8c0ddde30`. | Conversion theorem reading |

QuickChick's ppxlib 0.39.0 source archive was read on 2026-10-19, before
adopting the actual hosted export. Its MIT root grant and the OCaml-derived AST
files' LGPL-2.1 linking-exception notices are identified in the
[license receipt](docs/implementation/retained-evidence/dependencies-20261019/licenses/ppxlib.json).
Only the lock and qualification metadata are conveyed here.

The 2026-12-31 review checked each changed archive against the
[standalone Isla lock](tools/sail-isla/isla.Cargo.lock) or the
[driver lock](tools/sail-isla/driver/Cargo.lock) and read its license files.
Tokio and `libredox` use MIT. The other updates offer MIT or Apache-2.0.
The unchanged `r-efi` package offers MIT, Apache-2.0 or LGPL-2.1-or-later.
Its [AUTHORS file](https://github.com/r-efi/r-efi/blob/c0371abfefa6e779867c378f62f750747e320ca9/AUTHORS)
contains the MIT grant. These packages remain private development inputs.
The October readings below describe their respective earlier locks.

The [license census](docs/implementation/retained-evidence/dependencies-20261019/licenses/cargo.json)
records each archive checksum, package expression and own notice-file hashes.
The [exact-lock OSV reading](docs/implementation/retained-evidence/dependencies-20261019/licenses/cargo-osv.json)
records the remaining upstream-constrained advisories; the optional tool's README
owns their paths and compatible-release limits.
The selected grants are MIT or Apache-2.0, with Unlicense/MIT choices, the
Unicode-3.0 conjunction for unicode-ident and BSD-2-Clause alternatives for
zerocopy. The separate [idealloc census](docs/implementation/retained-evidence/dependencies-20261019/licenses/idealloc.json)
records its 45 same-graph updates, including 0BSD, BSL-1.0, Zlib and MPL-2.0
instruments. `pathfinder_simd`'s archive omits its license files, so its exact
source revision's MIT and Apache instruments were read. `dwrote`'s own source
notice supplies MPL-2.0 Exhibit A; the referenced full Mozilla terms were read.
The [direct bridge qualification](docs/implementation/retained-evidence/dependencies-20261019/memory-planner/idealloc.json),
[resolver comparison](docs/implementation/retained-evidence/dependencies-20261019/memory-planner/resolver.json)
and [OSV census](docs/implementation/retained-evidence/dependencies-20261019/memory-planner/osv.json)
record the fixed correctness fixture, six refusal controls and remaining
graph-constrained advisories. No benchmark was executed. No crate source or
resulting executable is conveyed here.

The 2026-10-19 optional-tool refresh passes the actual
[LSP protocol qualification](docs/implementation/retained-evidence/dependencies-20261019/sail-tools/lsp.json.archive.gz)
and [Isla replay qualification](docs/implementation/retained-evidence/dependencies-20261019/sail-tools/isla.json.archive.gz).
The LSP uses the declared 300-second strict-batch bound; optional in-process
cancellation remains unsupported. These are advisory development tools, not model
or proof-gate verdicts.

The build recipes retain source revisions/archive identities and dependency locks;
their native outputs are development tools and are not part of the device image.
MCP, JSON-RPC, JSON Schema and LSP are interface specifications used by authored
code, not copied SDK implementations. A change of selected files, dependency
closure or distribution needs a new license reading. These readings grant no
blanket permission over named exceptions and establish no correctness claim.

TFLite Micro's planner interface at `0afb6241d6e1e08e2f09efc4db2ba9eda538794c`
was reviewed on 2026-12-31. The Apache-2.0 `LICENSE`, `micro_memory_planner.h`
and `micro_common.h` match the SHA-256 hashes in the
[interface pin](tools/memory-planner/native/interfaces.json).
The native `memory-planner demo-tflm` command fetches the headers into the
guest build directory to compile and run the adapter. FreeHold redistributes
neither the headers nor the demonstration binary.

### Candidates whose terms decide a consumer

An upstream's license is read at the milestone that would incorporate it, never at release. [COPYRIGHT.md](COPYRIGHT.md#terms-this-tree-does-not-carry) states that rule as what preserves this tree's freedom from reciprocal and non-commercial terms; this section records its other half, which candidate's terms decide which consumer and what that consumer would have to open. No reading here is performed in advance of its milestone, no row of the tables above moves, and nothing is incorporated, pinned, vendored, or fetched by this record. A terms cell states the shape of the grant and cites the artifact that read it; the reading itself stays with its owner. The last column states what remains owed even where an identifier is already known, because the identifiers this table does cite were read at branch tips and a reading at a branch tip is not a reading at a revision; the rows citing no license file at all owe a first reading rather than a re-reading. Consumers are open cells of the [implementation plan](PLAN.md); the certified-search rows reach theirs through the arm that plan's Q27a records, so a different arm moves their consumer and not their terms.

| Candidate | Consumer it decides | Terms, and the artifact that read them | What the consumer would open |
| --- | --- | --- | --- |
| Unute | Optional [Q34g host comparison](docs/implementation/contracts/wasm-execution.md#unute-session-comparison) | [Paper only](https://arxiv.org/abs/2612.42643v1). No compiler revision or software grant identified. FreeHold distributes only its own fixture and adapters. | Before running an external build, review the selected compiler, runtime, generated C support, WasmCert and [CompCert](#compcert-and-secomp) terms for that use. |
| SMTCoq | Q3b, whose SMT facts take R-05-017's in-kernel reconstruction route | `CeCILL-C` version 1.0, at [the discovery collections](docs/assurance/proof-reuse/foundations.md#discovery-collections-and-search-limits) | The plugin's own `LICENSE` at the selected version |
| DeepSEA | Q19c's builder comparison, with Q2b's representation and lowering comparison | No license of its own, the tree's sole license text being CompCert's, at [the closest matches](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/docs/assurance/verification-strategy.md#closest-matches-to-the-complete-workflow) | That tree's single license text and its README, at the revision incorporated and for the files actually taken |
| CertiSuSLik's HTT, VST, and Iris certification backends | Q19c's builder comparison | No license file, with `GPL-3.0` declared in package metadata alone, at [the certified-synthesis reading](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/docs/assurance/verification-strategy.md#embedded-verification-and-certified-synthesis) | Each backend's own package metadata and source headers, in its own `TyGuS/ssl-htt`, `TyGuS/ssl-vst`, or `TyGuS/ssl-iris` tree rather than in the synthesizer's |
| FznDrcpCheck | Q5b, through the arm Q27a records | `MIT`, at [F06](docs/assurance/proof-reuse/foundations.md#f06-fzndrcpcheck-and-the-drcp-proof-system-reference) | Its `LICENSE` and `dune-project` at the revision selected |
| The CADE-26 line's Rocq LRAT checker | Q5b, through the arm Q27a records | Unread. Its distribution states no terms at all, at [F08](docs/assurance/proof-reuse/foundations.md#f08-lrat-and-its-two-certified-checkers-reference) | A license file inside the authors' `rat-checker.tar.gz`, or the authors themselves |

The three shapes below decide rather than merely exist, and each is recorded with its consumer.

**A copyleft term on a proof-surface dependency decides that dependency's consumer.** R-05-017 admits an SMT result only through in-kernel reconstruction and names that route after the plugin, so the terms reach Q3b exactly to the extent Q3b takes the plugin and not merely the style. What has already landed is out of their reach: `run.py model smt` puts the transcribed property suite to a solver directly and imports no witness, so no local result depends on the plugin today. The reading therefore decides Q3b against the line [the discovery reading](docs/assurance/proof-reuse/foundations.md#discovery-collections-and-search-limits) already draws through that grant, and the answer is not supplied by a forge classifier, by the terms of other Rocq plugins, or by the permissive licenses of the solvers whose witnesses the plugin accepts.

**A non-commercial term forecloses vendoring outright rather than pricing it.** DeepSEA is read and cannot become anything else, so the containment that keeps the verified compiler and the control-plane compiler usable as external producers does not apply: the act contemplated there is running a producer, and the act contemplated here is taking source. The grant is read per file and at the revision incorporated rather than off the parent project's name. The plan's Q27c cell states the reason and it is carried here as that cell's rather than as a reading taken in this record: CompCert's own current license dual-licenses a named subset under `LGPL-2.1-or-later` beside the non-commercial agreement, while the older copy DeepSEA vendors names GPL v2 for that subset, so two trees under one project's license do not carry one grant. [The CompCert and SECOMP decomposition](#compcert-and-secomp) names the dual-licensed directories and leaves the file enumeration to that license; which files the DeepSEA tree actually carries, and under which text, is what its own reading decides.

**An absent term is not a permissive one.** [F08](docs/assurance/proof-reuse/foundations.md#f08-lrat-and-its-two-certified-checkers-reference) reads the CADE-26 line's two checkers and finds one grant and one silence; what follows for the consumer is that the silent one is unlicensed until its authors say otherwise rather than free to take, one paper's two artifacts being two grants and the granted term reaching its sibling not at all. Nor does the `lrat_isa` checker that [the static-memory certificate integration](#optional-static-memory-research-tools) already fetches under a read MIT license supply terms for this row, that being a separate Isabelle/HOL development: this row's silence says nothing about that fetch, and that fetch says nothing about this row. The same reading holds for the CertiSuSLik backends, whose metadata declaration is not made permissive by the synthesizer's `BSD-2-Clause` license file sitting beside them in a different tree.

The surveyed members left out of the table decide no consumer here and are recorded as such rather than omitted, each with the ground that disposes of it before terms are reached: [the Lean certificate checkers](docs/assurance/proof-reuse/foundations.md#f09-the-lean-certificate-checkers-unqualified-lead) on their prover, [SCIP's exact mode and its VIPR certificates](docs/assurance/proof-reuse/foundations.md#f10-scips-exact-mode-and-vipr-certificates-unqualified-lead) on having no machine-checked component at all, and [the pseudo-Boolean proof-logging results](docs/assurance/proof-reuse/foundations.md#f11-pseudo-boolean-proof-logging-in-solvers-reference) on the unverified solvers their certificates attest for. [VeriPB and CakePB](docs/assurance/proof-reuse/foundations.md#f07-veripb-and-cakepb-reference) join them on the same kind of ground rather than on terms: CakePB's prover is HOL4, which [the plan's Q27a arms](PLAN.md#q-assessment-actions) group with the Lean developments as failing R-05-020's first condition before any yield is weighed, and VeriPB's own elaborating checker is unverified. [Ordeal](docs/assurance/proof-reuse/foundations.md#f12-ordeal-a-certificate-checked-bit-vector-solver-reference), qualified later, joins them on its prover, its checker's soundness being a Lean theorem. No row is written for a candidate whose terms decide nothing.
