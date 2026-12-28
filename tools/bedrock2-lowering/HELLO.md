# Purecap Gallina hello-world

[HelloWorld.v](HelloWorld.v) defines the greeting's character function in Gallina,
derives Bedrock2 through Rupicola, and prints C. The derived functional relation
ends at Bedrock2. The printed C function is retained verbatim, with its unused
Bedrock2 preamble excluded, and joined to the authored [C harness](hello_harness.c).
The contained compiler's accepted typed route emits only those two client functions.
No compiler source, runtime, external helper or library code is included in the
[generated corpus member](../../corpus/gallina-hello.s).

The harness stores pointers into a dedicated image-data array, reads each pointer
back, and uses it to read and write its value. The corpus wrapper checks every
greeting character and prints the actual values through HTIF. It clears `gp` on
success. The native trace check requires every image-data pointer slot to have
an aligned tagged store and an intact tagged reload; automatic call-frame saves
cannot satisfy this check. Overlapping writes invalidate pending stored values.

## Reproduction

Use the [pinned lowering switch](README.md#pinned-environment), Q39's locked
contained compiler and a current source-bound model simulator. All generated C, proof objects,
images, logs and receipts stay under the selected native lane. For example, from
the assigned Windows checkout:

```console
python tools/bedrock2-lowering/hello.py --stage /root/build/lane-<lane>/hello \
  --ccomp /root/build/lane-q39-replan-20261203/qual-v2-1/qualified/compiler/ccomp \
  --config /root/build/lane-q39-replan-20261203/qual-v2-1/qualified/compiler/compcert.ini \
  --simulator /root/build/lane-<lane>/simulator-dependency/build/c_emulator/sail_riscv_sim \
  --model-receipt /root/build/lane-<lane>/simulator-dependency/simulator-build.json \
  --check --controls
```

The qualified Q39 primary build (`qual-v2-1`) is recorded in [the Q39 port decisions](../../docs/implementation/contained-compiler-port-decisions.md#qualification-and-reuse-verdict); native execution receipts keep their original lane paths. The selected compiler digest is
`72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a`.
Its successful post-build qualification receipt and source manifest bind the released
[contained toolchain lock](../opam/contained-compiler.lock), actual prover,
OCaml and Menhir versions and executable hashes. Each qualification uses a new
clean build whose source, objects, installed libraries, tools and audit helpers
are sealed before queries. Its copied inputs must match that seal before a fresh
complete kernel audit. Interrupted original audits retain their unsuccessful
receipts and provide no acceptance evidence.

The recipe accepts a separately retained simulator only after matching its
successful build receipt, executable digest and complete current model-file population.
A complete model receipt requires successful configure, build and bundled `ctest`
stages. Q39's distinct focused receipt requires successful configure and the explicit
simulator target build, exact source and producer identities, and profile validation;
it records bundled tests as not run and full model acceptance as pending. General
target readers retain their complete-build contracts. To produce another current
focused dependency in the assigned checkout's lane:

```console
python tools/run.py model simulator --out /root/build/lane-<lane>/q39/simulator-dependency
```

The recipe binds
the original source closure, lowering lock, installed prover and complete Rocq
library trees including the native plugins under `lib/rocq-runtime`, compiler,
preprocessed C, compiler configuration, model receipt,
assembly, image and trace. Source and producer identities are checked again before
publishing `result.json`. `--check` compares regenerated assembly byte-for-byte with
the tracked member. `--export` intentionally replaces that member after a reviewed
input change; its new trace measurements also require a corpus manifest update.

Run the same command from a second isolated checkout with another native stage,
then compare `assembly_sha256` and `image_sha256` in the two receipts. Repeating
within one checkout establishes no independent-lane reproduction.

`--controls` assembles and executes three altered clients: an incorrect first
character, an integer store that strips a client pointer's tag, and a deleted
client pointer store. Each must execute and fail its declared check or trap.
These are detected compiling mutants; they are not compilation refusals.
`python tools/run.py test --only hello_world` exercises stale, damaged, untagged,
malformed and frame-only trace controls and refusal of runtime-dependent C extraction.

The receipt is finite execution evidence. It proves no C-printer correctness,
compiler simulation, source-to-binary refinement, secure compilation or hardware
refinement. M1.2f owns the accepted backend/component campaign; this image reuses
that prerequisite without repeating or broadening it.

## Q45 candidate reproduction

Use two clean, independent worktrees of the same commit as the successful
[hosted model snapshot](../ci/README.md#hosted-model-snapshots). Verify the
download against the retained workflow artifact and unpack it in each native
lane. In each checkout run the following with its own fresh stage, the unpacked
snapshot directory, and the directory containing the first
[sealed candidate](../../docs/implementation/contained-compiler-port-decisions.md#q45-contained-compiler-candidate).

```sh
python3 -B tools/bedrock2-lowering/hello.py --q45-candidate --check --controls \
  --stage "$lane_root/q45-hello" --model-snapshot "$lane_root/model-snapshot" \
  --ccomp "$compiler/ccomp" --config "$compiler/compcert.ini"
```

This mode requires the [build 1 qualification](../../docs/implementation/retained-evidence/q39/rocq-931-qualification-20261227/check-1.json)
and [candidate lock](../../docs/implementation/evidence/opam-20261224/contained-compiler.lock).
It refuses the second build, the production compiler, local simulator overrides
and `--export`. The ordinary recipe still requires the Q39 compiler. The
[snapshot reader](../ci/wasm_oracle_qualification.py#model_snapshot) checks
the complete unpacked file inventory, run URL, architecture and revision.
The [model checks](hello.py#model_receipt) also require the normal full CTest
receipt, matching build log, executable and current model sources. The hosted
producer identities remain recorded in that receipt.

Each candidate result must reproduce the [production client](../../docs/implementation/retained-evidence/dependencies-20261227/arm64/hello-production.json.gz),
including its derived client C, configuration, assembly, image, commit trace
digest, tagged reloads, greeting and three control results. Keep both
`freehold-q45-gallina-hello/1` receipts and check that their lanes differ and
their revision, snapshot, compiler, assembly and image hashes agree. These
checks do not change the production compiler or authorize firmware restaging.
