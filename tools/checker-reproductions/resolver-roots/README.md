# The checker's "Incompatible resolver roots" anomaly

Q35h's standalone reproduction of F-486 ([rocq-prover/rocq#22555](https://github.com/rocq-prover/rocq/issues/22555)).
Before the [resolver fix](https://github.com/rocq-prover/rocq/pull/22556),
`rocq c` accepted every file in this directory, but `rocqchk` aborted with
`Incompatible resolver roots: <application path> is not a subpath of <functor path>` when
checking an applied functor whose body opaquely ascribes (`:`) a module containing a
submodule. The failure arose in `add_delta_resolver` in `kernel/mod_subst.ml`.
The proof gate encountered this shape in VST 2.17's
`floyd/SeparationLogicAsLogicSoundness.v`.
[The anomaly record](../../../docs/assurance/checker-resolver-anomaly.md) documents the
reduction, measurements across released checkers and `rocq` master (`981bb63f`), and
[disposition](../../../docs/assurance/checker-resolver-anomaly.md#disposition). All files
here are authored from scratch and contain no VST code.

| File | What it holds | `rocq c` | `rocqchk -silent -o` at 9.1.1, 9.2.0 and 9.3.0 |
| --- | --- | --- | --- |
| `Minimal.v` | the trigger alone: empty module types, a functor sealing a module that holds an empty submodule, one application | accepts | exit 129, `Incompatible resolver roots: Repro.Minimal.R.M.N is not a subpath of Repro.Minimal.F.M.N` |
| `MinimalTransparent.v` | `Minimal.v` with `<:` for `:` | accepts | exit 0, summary written |
| `VstShape.v` | VST's shape and names: a functor sealing `CConseq` against a `with Module CSHL_Def := Def` signature, the sealed body aliasing the parameter, applied inside a second functor's body | accepts | exit 129, the message naming `…DeepEmbeddedSoundness.DeepEmbedded.CConseq.CSHL_Def` and `…DeepEmbedded.CConseq.CSHL_Def` |
| `VstShapeTransparent.v` | `VstShape.v` with `<:` for `:` | accepts | exit 0, summary written |
| `SealedNoSubmodule.v` | `VstShape.v` with the sealed module holding a constant and no submodule | accepts | exit 0, summary written |
| `AliasTypedField.v` | `VstShape.v` with one constant in the sealed module typed through its own alias field | accepts | exit 129: the resolver-roots message at 9.1.1, `Type error: IllFormedConstant` at 9.2.0 and 9.3.0 |

The record's reduction table says which other constructs were tried and found
inessential: the second file, the outer functor, the alias, the `with Module` clause,
the constant and the sibling module each leave the anomaly in place, and the seal, the
submodule under it, its position inside a functor body and the functor's application
each remove it.

The [Rocq 9.3.1 candidate](../../../docs/implementation/evidence/opam-20261224/rocq-regressions.md#freehold-resolver-tests)
compiles and recursively checks every file with no axioms. The fixture source
comments describe the historical versions above. Their bytes stay fixed for
comparison with the original measurement.

## Running

In the WSL guest, with the switch's name and an output directory on the guest's own
filesystem:

```
bash tools/checker-reproductions/resolver-roots/run.sh verifiedos-rocq-9.3.0-ocaml-5.4.1 /root/build/lane-<name>/resolver-roots
```

The script copies the files, compiles each with the switch's `rocq c -q -Q . Repro`,
checks each with `rocqchk -silent -o -Q . Repro Repro.<File>` and prints one line per
file with both exit statuses and the checker's message. `tools.txt` under the output
directory records both tool versions, both executable hashes and the source hashes.
Each `<File>.time` is GNU time's record of the check. The run installs nothing.

The script matches compiler and checker versions. It recognizes 9.1.1,
9.2.0 (also printed as `9.2`), 9.3.0 and 9.3.1. A mismatched or unmeasured
version pair exits 2. On 9.3.1 all checks must succeed. On the older releases,
each expected failure must match both the exit code and the diagnostic above.
Every successful check must print the measured axiom-free context, including
the indices section on 9.3. The wrapper exits zero only when all results match.
A differing case is marked `unexpected` and causes exit 1.
