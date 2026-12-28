# Rocq 9.3.1 regression checks

On 2026-12-24, the [candidate proof switch](proof-gate.lock) passed the
focused compiler and kernel checks below. This covers the upstream cofixpoint
fixes required by the [proof audit](../../../../tools/opam/README.md)
and the resolver cases in [Q35h](../../../assurance/checker-resolver-anomaly.md).
The [proof switch](../../../../tools/opam/proof-gate.lock) now uses this
export. [Cold Guest CI](../../../../tools/opam/README.md#rocq-dependency-refresh)
replays the checks after independently exporting the installed switch.

## Inputs

The aarch64 Linux run used opam 2.6.1 and a private copy of the
[replay switch](rocq.lock) with its extra `rocq-stdpp.1.13.0` removed.
The initial and final proof-switch exports both matched `proof-gate.lock`
byte for byte. The compiler reported Rocq 9.3.1 built with OCaml 5.4.1.
The SHA-256 digests of `rocq` and `rocqchk` were
`a569e27c0433f55d07a368f699e91ae4ebdceba09d9fbbfe1629b404aced20cd`
and `d42893271b295d7c064237b7c7dd887392406f59db7b8dcfb16fe56bd1e345f2`.

The unmodified fixtures came from the [9.3.1 release](https://github.com/rocq-prover/rocq/releases/tag/V9.3.1).
The SHA-256 of `rocq-9.3.1.tar.gz` matched
`2faee603cb93d283558ece301961d06ded0cb60cdb27d312b18e03d7002f53c3`
in the selected [opam metadata](https://github.com/ocaml/opam-repository/blob/da01f8fcf288d1fb5e87ecc68850f0c4b113f901/packages/rocq-core/rocq-core.9.3.1/opam).
The archive's `kernel/inductive.ml` contains the gate's required
`check_one_cofix` definition and `RecCallInNonMainMutual` rejection.

## Release tests

In the private switch, run this Bash loop in the extracted
[`test-suite/bugs`](https://github.com/rocq-prover/rocq/tree/V9.3.1/test-suite/bugs)
directory. Each compilation accepted the fixture's own assertions. The
nonrecursive and recursive checks both exited zero for every object.

```bash
set -eu
for name in bug_{15842,22287,22386,22387,22389,22424,22510,22555,22645}; do
  args=()
  if test "$name" = bug_22645; then args=(-native-compiler no); fi
  opam exec -- rocq c -q "${args[@]}" "$name.v"
  opam exec -- rocqchk -silent -o -norec "$name"
  opam exec -- rocqchk -silent -o "$name"
done
```

The cofixpoint cases `bug_22386` and `bug_22389` passed. The latter emitted
`register-all` warnings about the missing nested induction scheme.
`bug_22645` disables native compilation in its upstream options, leaving
the native path for issue 16599 untested. The universe-checking regression
`bug_22287` passed, as did the module-subtyping and resolver tests.

The recursive summaries reported no unsafe recursion, assumed positivity or
type-in-type use. Two summaries named assumptions. `bug_15842.DONTFAIL.id`
is a sealed field whose implementation defines the identity function.
`bug_22510.prop_ext` is the fixture's declared propositional extensionality
axiom. Both reports matter for interpreting a successful checker exit.
The other summaries reported no axioms.

## FreeHold resolver tests

The [resolver script](../../../../tools/checker-reproductions/resolver-roots/README.md#running)
compiled the unchanged fixtures from `63f85c27fb75b4745013c22f7e1a68b5c5f0f148`
and obtained a recursive `rocqchk -silent -o` summary with no axioms from each.
The 9.3.1 comparison passed. `Minimal`, `VstShape` and `AliasTypedField`
changed from 129 to zero. The controls kept their zero exits.

This resolves the standalone alias-field symptom in F-780. The
[private VST 2.17 check](../../../assurance/checker-resolver-anomaly.md#recursive-floyd-check-on-rocq-931)
records the separate F-486 result.
The [separate serialized-alias fix](../../upstream-prs.md#upstream-r-1)
and [admitted-library context check](../../../../tools/opam/README.md#merged-checker-and-printer-improvements)
have independent acceptance requirements.
