# SPDX-License-Identifier: Apache-2.0
"""Compare native delivery positions to [Gallina writes](../../proofs/AttestedDelivery.v#fixture_writes)."""

import subprocess
import sys
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from tests.host_c import _C17_FLAGS
from tests.test_attested_custody_bridge import (
    ATLS_INCLUDE,
    ATLS_SOURCE,
    CRYPTO_INCLUDE,
    CRYPTO_SOURCE,
    ROOT,
    SC_C,
    SC_H,
    SC_TEST_C,
)
from vos import env, proof_staging, toolenv
from vos.cli.proofs import STRICT

# Compare publication positions only. Both fixtures check the intended
# recipient, destination and payload in their own representation.
_TRIAL = """From Stdlib Require Import List Extraction ExtrOcamlBasic ExtrOcamlNatInt.
Require Import AttestedCustodyBridge AttestedDelivery.
Import ListNotations.

Definition command (digit : nat) : DeliveryCommand :=
  match digit with
  | 0 => first_issue
  | 1 => Issue witness_DeliveryView (fixture_grant 2 [6]) witness_DeliveryReply
  | 2 => on_time
  | 3 => release_at h_ctx_a 4 (fixture_grant 3 [5])
  | 4 => release_at h_ctx_a 7 witness_DeliveryGrant
  | _ => Cancel
  end.

Definition observed (digits : list nat) : option bool :=
  match fixture_writes (map command digits) with
  | [] => Some false
  | [(3, 8, [5; 6])] => Some true
  | _ => None
  end.

Extraction "delivery.ml" observed.
"""

# Replaying each prefix identifies the first publication without assigning
# any meaning to the return code of a later operation. The fixture uses small
# natural numbers, including its arithmetic stand-ins for cryptographic tags.
_DRIVER = r"""
let mask index =
  let rec replay digits prefix bits position =
    if position = 4 then bits
    else
      let prefix = prefix @ [digits mod 6] in
      let bits =
        match Delivery.observed prefix with
        | Some true when bits = 0 -> 1 lsl position
        | Some true -> bits
        | Some false when bits = 0 -> 0
        | _ -> failwith "lost, repeated or incorrect Gallina publication"
      in replay (digits / 6) prefix bits (position + 1)
  in replay index [] 0 0
let () =
  for index = 0 to int_of_string Sys.argv.(1) - 1 do
    Printf.printf "%d %d\n" index (mask index)
  done
"""
_COUNT = 6 ** 4


def _run(work: Path, *argv: str) -> bytes:
    result = subprocess.run(argv, cwd=work, capture_output=True, timeout=180, check=False)
    ensure(result.returncode == 0, f"{argv[0]} failed: {result.stderr or result.stdout!r}")
    return result.stdout


def _extract(work: Path, library: Path) -> bytes:
    (work / "Trial.v").write_text(_TRIAL, encoding="utf-8")
    (work / "driver.ml").write_text(_DRIVER, encoding="utf-8")
    _run(work, *env.rocq_command(), "-q", "-Q", str(library), "", "Trial.v")
    ocamlopt = env.opam_root() / env.ROCQ_SWITCH / "bin" / "ocamlopt"
    _run(work, str(ocamlopt), "delivery.mli", "delivery.ml", "driver.ml", "-o", "trial")
    return _run(work, "./trial", str(_COUNT))


def _native(work: Path) -> bytes:
    includes = [f"-I{path}" for path in (SC_H.parent, ATLS_INCLUDE, CRYPTO_INCLUDE)]
    sources = (SC_C, ATLS_SOURCE, CRYPTO_SOURCE, SC_TEST_C)
    _run(work, "clang", *_C17_FLAGS, *includes, *map(str, sources), "-o", "custody")
    return _run(work, "./custody", "--delivery-traces")


def _compare(expected: bytes, native: bytes) -> None:
    rows = native.splitlines(keepends=True)
    ensure(len(rows) == _COUNT, f"wrong native delivery row count {len(rows)}")
    for index, (want, actual) in enumerate(zip(expected.splitlines(keepends=True), rows, strict=True)):
        ensure(actual == want, f"delivery trace {index} expected {want!r}, got {actual!r}")


def _comparison() -> None:
    base = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="attested-delivery-", dir=base) as directory:
        work = Path(directory)
        library = work / "library"
        staged = proof_staging.stage(ROOT, library, ("AttestedDelivery.v",))
        flags = ["-Q", str(library), ""]
        for source in staged.sources:
            result = subprocess.run([*env.rocq_command(), "-q", *flags, *STRICT, source.name],
                                    cwd=library, capture_output=True, timeout=90, check=False)
            ensure(result.returncode == 0 and not result.stderr and not result.stdout,
                   f"strict compile of {source.name} failed: {result.stderr or result.stdout!r}")
        _run(library, *env.rocqchk_command(), "-silent", *flags, "AttestedDelivery")
        expected = _extract(work, library)
        actual = _native(work)
        _compare(expected, actual)
        # Index 12 issues, delivers, then retries twice from copied sessions.
        rows = actual.splitlines(keepends=True)
        ensure(rows[12] == b"12 2\n", "missing second-command publication")
        rows[12] = b"12 0\n"
        try:
            _compare(expected, b"".join(rows))
        except AssertionError as error:
            ensure("delivery trace 12 " in str(error), f"wrong refusal: {error}")
        else:
            raise AssertionError("delivery comparison accepted a missing publication")
        staged.validate(ROOT)


def cases() -> list[Case]:
    return [Case("four-command local delivery traces", _comparison, lane="toolchain")]
