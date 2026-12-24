#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Compare each reproduction with its [measured checker result](README.md#running).
# Usage: run.sh SWITCH OUTDIR, with OUTDIR on the lane's native filesystem.
set -eu -o pipefail
SW=$1; OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
FILES="Minimal MinimalTransparent VstShape VstShapeTransparent SealedNoSubmodule AliasTypedField"
BIN=$(opam var --switch="$SW" bin)
checker=$("$BIN/rocqchk" --version)
compiler=$("$BIN/rocq" --version)
version=${checker#"The Rocq Proof Checker, version "}
if [[ $checker == "$version" || ${compiler%%$'\n'*} != "The Rocq Prover, version $version" ]]; then
  echo "Unrecognized or mismatched tools: $checker / $compiler" >&2
  exit 2
fi
case "$version" in
  9.2) version=9.2.0 ;;  # The original 9.2 release omitted the patch number.
  9.1.1|9.2.0|9.3.0|9.3.1) ;;
  *) echo "No measured resolver results for Rocq $version" >&2; exit 2 ;;
esac

# The older checkers omit the indices section. All fixtures with successful
# checks have the same axiom-free context within each measured release.
summary() {
  cat <<'EOF'
CONTEXT SUMMARY
===============
* Theory: Set is predicative
* Theory: Rewrite rules are not allowed
* Axioms: <none>
* Constants/Inductives relying on type-in-type: <none>
* Constants/Inductives relying on unsafe (co)fixpoints: <none>
* Inductives whose positivity is assumed: <none>
EOF
  if [[ $version == 9.3.* ]]; then
    cat <<'EOF'
* Inductives relying on indices not mattering:
Corelib.Init.Datatypes.eq_true
Corelib.Init.Logic.eq
EOF
  fi
}

diagnostic() {
  local application functor
  if [[ $1 == AliasTypedField && $version != 9.1.1 ]]; then
    echo "Fatal Error: Type error: IllFormedConstant"
    return
  elif [[ $1 == Minimal ]]; then
    application=R.M.N; functor=F.M.N
  else
    functor=DeepEmbedded.CConseq.CSHL_Def
    application=DeepEmbeddedSoundness.$functor
  fi
  cat <<EOF
Fatal Error: Anomaly
"Incompatible resolver roots: Repro.$1.$application is not a subpath of Repro.$1.$functor"
Please report at http://rocq-prover.org/bugs/.
EOF
}

mkdir -p "$OUT"
cd "$OUT"
cp "$HERE"/*.v .
{ printf '%s\n' "$checker" "$compiler"; sha256sum "$BIN/rocqchk" "$BIN/rocq" ./*.v; } > tools.txt
unexpected=0
for f in $FILES; do
  expected=0; report=$(summary)
  if [[ $version != 9.3.1 && $f =~ ^(Minimal|VstShape|AliasTypedField)$ ]]; then
    expected=129; report=$(diagnostic "$f")
  fi
  c=0; k=n/a; msg="rocq c failed"
  mark=$'\t'"unexpected (expected rocqchk $expected and the Rocq $version report)"
  opam exec --switch="$SW" -- "$BIN/rocq" c -q -Q . Repro "$f.v" > "$f.compile.log" 2>&1 || c=$?
  if (( c == 0 )); then
    k=0
    opam exec --switch="$SW" -- /usr/bin/time -v -o "$f.time" "$BIN/rocqchk" \
      -silent -o -Q . Repro "Repro.$f" > "$f.stdout" 2> "$f.stderr" || k=$?
    actual=$(sed -e '/^\[WARNING\] Running as root is not recommended$/d' \
      -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$f.stderr")
    if [[ $k == "$expected" && $actual == "$report" && ! -s $f.stdout ]]; then
      mark=
      if (( k == 0 )); then msg="summary written"; else msg=${actual//$'\n'/ }; fi
    else
      msg="check $f.stderr and $f.stdout"
    fi
  fi
  if [[ -n $mark ]]; then unexpected=1; fi
  printf '%s\trocq c %s\trocqchk %s\t%s%s\n' "$f" "$c" "$k" "$msg" "$mark"
done
exit "$unexpected"
