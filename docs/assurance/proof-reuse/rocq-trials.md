# Isolated Rocq reuse trials

The [development dependency review](../../../PLAN.md#development-dependencies-and-independent-checks)
tested two interfaces on 2026-12-27 at FreeHold `83a4d292`. Neither enters the
proof gate. Use the [selected archives and licenses](../../../THIRD-PARTY.md#rocq-trial-inputs)
and the [Rocq switch](../../../tools/opam/rocq.lock) in a private native lane.
The runs used Rocq 9.3.0, Stdlib 9.2.0, OCaml 5.4.1, Zarith 1.14 and Dune
3.24.2. The shell examples assume Bash with that switch active and each
archive unpacked in a separate clean directory. Keep all build and extraction
outputs there. None of the steps installs a package.

## Rocq Bottom and unsigned addition

Gammalphi's Rocq Bottom 0.2.1 can propose a mathematical bound for
[overflow checks](../../spec.md#r-05-145). For an offset of 16 and an unsigned
32-bit length, the largest safe length is 4294967279. Raising that limit by
one must produce 4294967296 as the upper bound and fail the width check.

[The interval theorem](https://github.com/gammalphi/rocq-bottom/blob/91363ac626d9872a2e786aa840fada3fe560d4a0/Transfer_function/ZInterval/AddTheory.v#L282-L286)
`interval_add_exact` equates the represented sum and the image of `Z.add`
when both input intervals are nonempty. The release's [Dune project](https://github.com/gammalphi/rocq-bottom/blob/91363ac626d9872a2e786aa840fada3fe560d4a0/dune-project)
uses the removed `coq 0.8` extension. Dune refused configuration. The
unchanged theorem compiled directly with notation and deprecation warnings.
`Print Assumptions` reported closure and recursive `rocqchk` reported no axioms.

Run from the Rocq Bottom root.

```bash
set -euo pipefail
ropt=(-R . RocqBottom -R fast-extraction FastExtraction)
sources=$(rocq dep "${ropt[@]}" -sort Transfer_function/ZInterval/AddTheory.v)
for f in $sources; do
  rocq c -q "${ropt[@]}" "$f"
done
printf '%s\n' 'From RocqBottom.Transfer_function.ZInterval Require Import AddTheory.' \
  'Print Assumptions interval_add_exact.' > CheckAdd.v
rocq c -q "${ropt[@]}" CheckAdd.v
rocqchk -silent -o "${ropt[@]}" RocqBottom.Transfer_function.ZInterval.AddTheory
```

The [published OCaml interface](https://github.com/gammalphi/rocq-bottom/blob/91363ac626d9872a2e786aa840fada3fe560d4a0/ocaml/tf_zinterval/ZIntervalTransferAPI.ml#L12-L22)
passed both checks below. Two inclusions check exact endpoints. The final
test separately checks containment within the allowed range.

```bash
mkdir interval-trial
cp ocaml/{abstractioncombination,backward,quadrivalent,tf_quadrivalent,zinterval,tf_zinterval}/*.{ml,mli} interval-trial/
cd interval-trial
cat > trial.ml <<'OCAML'
module F = ZIntervalTransferAPI.Forward

let trial upper expected fits =
  let off = F.const (Z.of_int 16) in
  let len = ZInterval.join (F.const Z.zero) (F.const (Z.of_string upper)) in
  let sum = F.add off len in
  let bounds hi = ZInterval.join off (F.const (Z.of_string hi)) in
  let exact = bounds expected in
  assert (ZInterval.is_included sum exact && ZInterval.is_included exact sum);
  assert (ZInterval.is_included sum (bounds "4294967295") = fits)

let () =
  trial "4294967279" "4294967295" true;
  trial "4294967280" "4294967296" false
OCAML
src=$(ocamldep -sort *.mli *.ml)
ocamlfind ocamlc -package zarith -linkpkg $src -o trial
./trial
```

The trial used the shipped extraction. It did not regenerate it or prove
correspondence to Zarith. The [export](https://github.com/gammalphi/rocq-bottom/blob/91363ac626d9872a2e786aa840fada3fe560d4a0/Transfer_function/ZInterval/ZIntervalTransferAPI.v#L188-L192)
requires nonempty inputs in Rocq. Extraction erases that evidence. Keep this
as an offline proposal step. A local proof must bind the actual operand
ranges, operation and width to the site. R-05-146 retains the closed-numeral
decision and the release proof for runtime-dependent bounds. An operation
count over arbitrary-precision integers supplies no native time or space bound.

## rocq-partial and recursive inference

Théo Winterhalter, Meven Lennon-Bertrand and Kenji Maillard's
[rocq-partial v0.2](https://github.com/TheoWinterhalter/rocq-partial/blob/a75b3bd9d45d846775ca505f66c979e6b509c364/opam)
requires Rocq core ≥ 9.2, Stdlib ≥ 9.0 and Equations ≥ 1.3.1.
`From Equations Require Import Equations.` failed on the unmodified switch.
Building Equations 1.3.2+9.3 into Dune's private staging directory supplied
the plugin and theory. Set `EQUATIONS` to its absolute source root and run
from the rocq-partial root.

```bash
set -euo pipefail
(cd "$EQUATIONS" && dune build -j 2 -p rocq-equations @install)
lib="$EQUATIONS/_build/install/default/lib"
export OCAMLPATH="$lib:$OPAM_SWITCH_PREFIX/lib"
export ROCQPATH="$lib/coq/user-contrib"
sources=$(rocq dep -R theories Partial -sort theories/Examples.v)
for f in $sources; do
  rocq c -q -R theories Partial -output-directory src "$f"
done
printf '%s\n' 'From Partial Require Import PFix Examples.' \
  'Print Assumptions pfix_graph.' 'Print Assumptions pfix_ind.' \
  'Print Assumptions infer_x.' > CheckPartial.v
rocq c -q -R theories Partial CheckPartial.v
rocqchk -silent -o -R theories Partial Partial.Examples
cd src
cat > trial.ml <<'OCAML'
open Extracted
let () =
  assert (infer_x [] good_if = Success Bool);
  assert (infer_x [] bad_if = Exception "Arr ≠ Bool")
OCAML
ocamlopt -w -20 extracted.mli extracted.ml trial.ml -o trial
./trial
```

The [example](https://github.com/TheoWinterhalter/rocq-partial/blob/a75b3bd9d45d846775ca505f66c979e6b509c364/theories/Examples.v#L227-L273)
compiled with notation warnings in `Effects.v`. Fresh OCaml extraction
returned `Success Bool` for equal branch types and `Exception "Arr ≠ Bool"`
when the unused branch was a function. A returned type error is a defined
result. The example has no separate resource-exhaustion outcome.

`Print Assumptions` reported all three queried declarations closed. Recursive
`rocqchk` succeeded and listed
`Stdlib.Logic.FunctionalExtensionality.functional_extensionality_dep`
in the loaded context. Preserve both readings when assessing a narrower
client. No clean whole-context assumption result follows from those three
queries.

[The domain](https://github.com/TheoWinterhalter/rocq-partial/blob/a75b3bd9d45d846775ca505f66c979e6b509c364/theories/PFix.v#L75-L76)
asserts that some result is in the function graph.
[The induction rule](https://github.com/TheoWinterhalter/rocq-partial/blob/a75b3bd9d45d846775ca505f66c979e6b509c364/theories/PFix.v#L476-L482)
supports reasoning about a returned value. For the
[bounded checker](../cic-checker-qualification.md#partial-checker-proof-obligations),
both calls that infer branch types must draw from the same remaining work
budget. Local proofs must cover termination, exhaustion, peak space,
budget monotonicity and accepted PCUIC judgments. Extracting a function
that takes a domain proof in Rocq supplies none of these guarantees for
arbitrary bytes.
