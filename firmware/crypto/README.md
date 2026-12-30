# Boot signature verification

[slh256s.c](slh256s.c) implements SLH-DSA-SHAKE-256s verification from
[NIST FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), including WOTS+, FORS,
XMSS and the hypertree. [mldsa87.c](mldsa87.c) implements ML-DSA-87 verification
from [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) and the repository's
[functional reference](../../proofs/MlDsa.v). Both are original Apache-2.0 C
using [keccak.c](keccak.c), fixed local arrays, bounded loops and no allocation.
The ML-DSA matrix and challenge samplers refuse when the reference's finite
budgets are exhausted. No sampler manufactures missing coefficients.

[vos_signature.h](../include/vos_signature.h) separates the internal message,
pure contextual message and ML-DSA external-mu interfaces. Pure verification
binds the context prefix; internal verification adds no prefix. Neither accepts
prehash dispatch. The byte-message resource limit is 65536 bytes and context
length is at most 255 bytes. These bounds belong to the C interface, not FIPS.
Exact key/signature lengths are checked before reading them. Caller storage
must remain readable and immutable for the entire call.

`vos_boot_slh256s_verify` binds the existing `vos_rot_policy.verify` callback to
FIPS 205 Algorithm 20 over exactly the fixed signed boot prefix. Static
assertions bind its signature and root sizes to the boot layout owner. The
boot harness selects it with `python tools/run.py boot-handoff run
--signature-scheme slh256s`, including the input-race control and main-die
emulation from the released bytes. The default fixture mode stays explicit.
The independent comparison campaign is `python tools/run.py boot-crypto run --gallina`.

Keccak keeps its unchanged round constants in a bounded local array and expands
the fixed theta, rho/pi and chi topology with scalar lane locals and literal
rotation offsets in a nonrecursive round helper. This removes repeated indexed
array addressing from the scalar RoT binary without changing
the algorithm, 24-round count or input bounds. Local storage fits the accepted
purecap compiler's scalar-global profile.
The [target translation unit](../harness/slh_target.c) and `boot-handoff
signature-target` retain a bounded RoT-profile trial with real header inputs.
Use `python tools/run.py boot-handoff signature-target --help` for inputs: a real
signed boot image, its raw public key, an explicit contained compiler and a
successful model build receipt. The positive must complete with HTIF success
before the corrupt-signature and wrong-root controls run. A cutoff or timeout
records no verdict and leaves those controls unexecuted. Compilation or an
instruction-limited run without an HTIF verdict supplies no signature target
acceptance. Target code and data stay in the native output lane.

The campaign compiles host C with warnings as errors, freestanding options and
AddressSanitizer/UndefinedBehaviorSanitizer. It compares every applicable
byte-oriented pure, internal and external-mu verification input in pinned NIST
ACVP files, records excluded prehash/partial-byte inputs, and compares positive
and corrupted signatures with private source-built OpenSSL 3.5.9. `--gallina` additionally
extracts the exact ML-DSA reference and compares each selected interface and its
refusals. It also compares streaming SHAKE256 against `Keccak.v` and Python's
independent digest over empty inputs and absorb/padding/squeeze rate boundaries.
`--first` runs one positive per scheme as an explicitly incomplete
development checkpoint. Neither option can claim target acceptance.

The external oracle and disposable image signers share
[one source/build identity owner](../../tools/vos/openssl.py). Install it with
`python3 tools/ci/bootstrap_openssl.py --prefix /root/build/lane-<assignment>/openssl-3.5.9 --jobs 2`,
then set `VOS_OPENSSL_ROOT` to that prefix. The command also supports
`--github-env` and `--github-path` for hosted provisioning. Each consumer refuses
a different release, changed build identity or a foreign loaded crypto library;
the system OpenSSL package is unchanged. Source license, build and actual
executable/library identities replace distribution-package claims in new receipts.
The [dependency-refresh contract](../../docs/assurance/pq-reference-contract.md#executable-oracle-dependency-refresh)
requires separate complete hosted oracle campaigns before refreshed acceptance.

`boot-crypto target` compiles [signature_target.c](signature_target.c) through
the accepted contained compiler and executes all five real signature interfaces
on the scalar RoT profile. It takes `--ccomp` with repeated `--ccomp-arg` options,
or `--staged` for the [staged streams](#staged-target-streams), and `--simulator`
and `--build-receipt`. The compiler's native `build-result.json` and
`build-inputs.json` must bind its executable and unchanged source archive.
The target population is one pinned ACVP positive per interface and each
applicable authored corruption, root, message, context and length refusal.
The full host population remains separately recorded. `--first` selects only
the positive target cases and cannot establish that refusal coverage. Repeated
`--mode` options select interfaces; a receipt covering fewer than five records
its selection and is complete only as a shard of a joined campaign.
Exact ABI lengths accompany bounded read-only input capabilities. Timeout,
instruction exhaustion and traps supply no signature decision. The report
binds source, compiler, model, input, assembly, ELF and log identities and records
unexecuted cases. Firmware release and the complete boot chain retain their
separate joins.

The crypto composition reserves an exactly aligned 32 KiB stack and refuses
a compiler stream whose conservative sum of function frames exceeds it.
`--jobs` permits one to six isolated target cases. All selected interfaces
compile or load before execution, and each interface's accepted positive gates
its refusal controls. Final records use population order regardless of completion
order. Duplicate, contradictory and malformed HTIF lines refuse the run.

The same campaign generates an authored header signature using OpenSSL and
tests the actual RoT release with a valid image, a corrupted signature, a wrong
root, an over-length payload field and a corrupted payload. A refused image
must leave zero payload storage, unchanged handoff storage and no release call.
The over-length field must refuse before signature verification. These checks
do not execute the RoT hart or the main-die handoff.

Downloads stay in the native lane with pinned hashes and complete source
notices. The NIST ACVP source is revision
`975de31eb83d87039ec88934fdc47d8c312b892d`, which
[the pin owner](../../tools/vos/acvp.py) holds with each fetched file's SHA-256;
its README notice grants use and copying with attribution and the notice
retained. No NIST or OpenSSL implementation is incorporated.
[THIRD-PARTY.md](../../THIRD-PARTY.md) records the source/license boundary. The receipt binds source bytes before and after
the run, the C compiler and executable, OpenSSL and its libraries, vector
revision/digests and optional Gallina extraction. A workspace lock protects
shared campaign files. Starting or failing a rerun replaces a previous passing
report with an incomplete or failed status.

`python tools/run.py test --only boot_crypto` runs offline adapter and receipt
controls. Its native cases compile C, accept both public fixtures and refuse
their corrupted neighbors as well as invalid lengths and all-zero signatures.
The [fixtures](fixtures.json) are authored inputs signed by OpenSSL, not NIST
vectors or copied implementation. Decode each fixture's `message` and `context`
from hex to reproduce its exact signed inputs. Both messages end with a zero
byte followed by every byte value from 0 through 255 in order. The recipe is
`openssl genpkey -algorithm SLH-DSA-SHAKE-256s` (respectively `ML-DSA-87`),
`openssl pkey -pubout -outform DER`, and `openssl pkeyutl -sign` with
`-pkeyopt hexcontext-string:56657269666965644f5300ff`. Random generated signing
keys are disposable test inputs and are absent from the fixture file. The
file records the generator executable/library identities and notice hashes;
the full campaign rechecks its positive and corrupted signatures against
OpenSSL and, for ML-DSA, Gallina when selected.

The qualified vector/oracle campaign is separate from Host CI and
Guest CI. Host execution and comparison are functional evidence; the
[hosted target campaign](#hosted-target-campaign) supplies target execution
evidence for the staged streams. Firmware execution on the RoT composition,
binary refinement, constant-time and masking claims remain open under M7.1f's
joins.

## Staged target streams

`python tools/run.py boot-crypto stage --ccomp PATH --ccomp-arg=ARG` compiles
all five interfaces through the contained compiler, applies the dialect and stack
checks and writes [target/](target/): one stream per interface, each a three-line
generated header followed by the compiler's exact bytes, and
[manifest.json](target/manifest.json). The manifest binds each stream's SHA256,
path-free compile arguments and frame sum, the compiler build's revision and
executable and receipt digests, the configuration file's digest and every checkout
file that the preprocessor's line markers name. It also lists by name every file in
the checkout directories an include can search, each read file's own directory and
each `-I` directory, so an added header that would shadow a read one also counts as
a change. A source that changes between two interfaces' compilations refuses the
staging. `--check` recompiles and compares without writing. Staging runs only where the contained compiler is provisioned;
its native `stage.json` keeps the literal arguments and preprocessed-unit digests,
which name that checkout's paths.

`boot-crypto verify` holds the tracked files to their manifest and to this
checkout's sources on either lane. `boot-crypto target --staged` executes them
instead of compiling. It refuses compiler arguments, a changed bound source, an
added or removed file in a searched directory, an altered stream or header, a
missing or unowned file and a frame sum that disagrees with the manifest, and it
repeats the dialect and stack checks. Its receipt records `"compilation": "staged"`
and the manifest's digest. The compiler's provenance is the staging record, not a
check made where the streams execute. Editing a bound source, or adding, removing
or renaming a file in a searched directory, makes the streams stale until they are
staged again; editing an unread file there, such as this README, does not.

Target verification, execution and fresh staging require a complete contained
compiler receipt, including `build_receipt: present` and every native tool identity
bound to the released toolchain lock. Historical manifests with exactly the four
well-formed fields `revision`, `kind`, `compiler_sha256` and `source_count` remain
retained evidence. K-88 alone may inspect their source and indexed-byte integrity
without accepting their producer: its passing line names historical incomplete
compiler provenance and states that target acceptance is unavailable. A current
or partially present receipt must meet the complete provenance check even during
that inspection. Receipt fields are never inferred or fabricated.

## Hosted target campaign

[boot-crypto-target.yml](../../.github/workflows/boot-crypto-target.yml) executes
the complete campaign from the staged streams on GitHub-hosted Linux. Pushes to
`main` that change [target/](target/) or the workflow start it; manual dispatch
accepts a revision already on `main` and a per-case timeout of at most 9,600 s,
9,000 s by default, so that a positive and its refusals fit the execution step.
One campaign runs at a time, and a newer run cancels an older one, queued or
running, which then joins no receipt. After readiness, one producer verifies
the streams, restores Guest CI's Sail toolchain and memo read-only and builds
a [full simulator](../../tools/ci/README.md#hosted-model-snapshots).
Each interface runner verifies its streams, the campaign archive, model inputs,
simulator, libraries, receipt and build log. It runs with `--mode` and `--jobs 4`,
so its positive still gates its refusals. The join checks the shared simulator
and receipt identities before `boot-crypto join` composes the five receipts.
The campaign requires every interface exactly once,
identical source, model, manifest, compiler and vector identities, the same
recorded per-case timeout and instruction limit, verdicts that agree with their
cases, and unexecuted cases listed. A failed case fails the
joined receipt; an inconsistent set is refused. The run retains each interface's
receipt and logs and the joined `report.json` for 30 days. A passing joined
receipt is target execution evidence for the staged streams at its revision; the
firmware join and the limits above remain.

The retained passing receipt for the manifest with SHA-256
`bdd11e25e9dc00692d8f4cac17049c402c49f6062875a55bb45893a1164fbd05` is run
36954830093's at `b906dbdd`: the joined
[`out/boot-crypto-target/36954830093/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/report.json.archive.gz),
SHA-256 `aaae5ece67b69a24328e39b74a41804077dcb3d58c9080e2825663a091df9c67`, and
the interface receipts whose digests it binds,
[`out/boot-crypto-target/36954830093/slh/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/slh/report.json.archive.gz),
[`out/boot-crypto-target/36954830093/slh-internal/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/slh-internal/report.json.archive.gz),
[`out/boot-crypto-target/36954830093/mldsa/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/mldsa/report.json.archive.gz),
[`out/boot-crypto-target/36954830093/mldsa-internal/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/mldsa-internal/report.json.archive.gz)
and
[`out/boot-crypto-target/36954830093/mldsa-mu/report.json`](../../docs/implementation/retained-evidence/out/boot-crypto-target/36954830093/mldsa-mu/report.json.archive.gz).
