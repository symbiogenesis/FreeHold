# SPDX-License-Identifier: Apache-2.0
"""Compare the locked Gallina service to every generated native raster vector."""

import subprocess
import sys
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from tests.test_raster_export import ROOT, _invalid, _record, _valid
from vos import env, proof_staging, toolenv
from vos.cli.proofs import STRICT
from vos.raster_export import project

# Use OCaml extraction as an executable differential. The kernel checks the
# original terms independently. Inputs to this test fit in unsigned 16 bits.
# No extracted integer can exceed the host int range at this geometry.
_TRIAL = """From Stdlib Require Import List Extraction ExtrOcamlBasic ExtrOcamlNatInt.
Require Import RasterExport.
Import ListNotations.

Definition run_case (source : list nat) (x y w h cap : nat) :=
  let g := grant 7 1 1 71 11 31 41 42 cap in
  let other := grant 7 1 1 71 11 31 43 42 cap in
  match project source (crop x y w h) with
  | None => None
  | Some r =>
    let pending := select_review g g r in
    let holder := (g, r) in
    let output := confirm pending holder g g 7 cap in
    let replay := confirm (remaining output) holder g g 7 cap in
    let wrong := confirm pending holder g other 7 cap in
    match delivery output, delivery replay, delivery wrong with
    | Some (target, wire), None, None =>
      let preview := flat_map (fun p => [red p; green p; blue p]) (pixels r) in
      if agrees grant_dec target g then Some (preview, wire) else Some ([], [])
    | _, _, _ => Some ([], [])
    end
  end.

Extraction "raster.ml" run_case.
"""

# The corpus is exactly the length-prefixed input consumed by the C test.
# Read one octet at a time in sequence, independent of evaluation order.
_DRIVER = """
let word () =
  let low = input_byte stdin in
  low + 256 * input_byte stdin
let bytes n = List.init n (fun _ -> input_byte stdin)
let check i =
  let size = word () in
  let cap = word () in
  let x = word () in
  let y = word () in
  let w = word () in
  let h = word () in
  let source = bytes size in
  let expected =
    if cap = 0 then None
    else let preview = bytes (cap - 18) in Some (preview, bytes cap)
  in
  if Raster.run_case source x y w h cap <> expected then begin
    Printf.eprintf "raster disagreement at case %d\\n" i;
    exit 1
  end
let () =
  for i = 1 to int_of_string Sys.argv.(1) do check i done;
  match input_byte stdin with
  | exception End_of_file -> ()
  | _ -> failwith "unconsumed raster data"
"""


def _comparison() -> None:
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="raster-proof-", dir=work) as directory:
        temp = Path(directory)
        stage = temp / "library"
        staged = proof_staging.stage(ROOT, stage, ("RasterExport.v",))
        flags = ["-Q", str(stage), ""]
        for artifact in staged.sources:
            built = subprocess.run([*env.rocq_command(), "-q", *flags, *STRICT, str(artifact)],
                                   cwd=stage, capture_output=True, text=True, timeout=90, check=False)
            ensure(built.returncode == 0 and not built.stderr and not built.stdout,
                   f"strict compile of {artifact.name}: {built.stderr or built.stdout}")
        checked = subprocess.run([*env.rocqchk_command(), "-silent", *flags, "RasterExport"],
                                 cwd=stage, capture_output=True, text=True, timeout=180, check=False)
        ensure(checked.returncode == 0, f"kernel recheck: {checked.stderr or checked.stdout}")
        (temp / "Trial.v").write_text(_TRIAL, encoding="utf-8")
        (temp / "driver.ml").write_text(_DRIVER, encoding="utf-8")
        ocamlopt = env.opam_root() / env.ROCQ_SWITCH / "bin" / "ocamlopt"
        for args in ([*env.rocq_command(), "-q", *flags, "Trial.v"],
                     [str(ocamlopt), "raster.mli", "raster.ml", "driver.ml", "-o", "trial"]):
            built = subprocess.run(args, cwd=temp, capture_output=True, text=True, timeout=90, check=False)
            ensure(built.returncode == 0, f"raster extraction: {built.stderr or built.stdout}")
        records = [_record(raw, crop, project(raw, crop)) for raw, crop in _valid()]
        records.extend(_record(raw, crop, None) for raw, crop in _invalid())
        run = subprocess.run(["./trial", str(len(records))], cwd=temp, input=b"".join(records),
                             capture_output=True, timeout=120, check=False)
        ensure(run.returncode == 0, f"extracted raster service: {run.stderr!r}")
        # Change the last exported byte without changing the approval.
        altered = records[0][:-1] + bytes([records[0][-1] ^ 1])
        refusal = subprocess.run(["./trial", "1"], cwd=temp, input=altered,
                                 capture_output=True, timeout=10, check=False)
        ensure(refusal.returncode == 1 and refusal.stderr == b"raster disagreement at case 1\n",
               f"changed wire did not fail at comparison: {refusal.stderr!r}")
        staged.validate(ROOT)


def cases() -> list[Case]:
    return [Case("kernel replay and extracted raster handoff", _comparison, lane="toolchain")]
