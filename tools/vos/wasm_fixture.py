# SPDX-License-Identifier: Apache-2.0
"""Inspect a host comparison fixture or emit its exact Wasm bytes."""

import argparse
import json
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path
from typing import cast

from vos.jsonutil import unique_object
from vos.pyversion import require_supported

_ROOT = Path(__file__).resolve().parents[2]
_TRIAL = _ROOT / "tools" / "wah-trial"
_MANIFEST = _TRIAL / "suspended-import.json"
_SOURCE = _TRIAL / "resume.c"
_GUEST_ARRAY = re.compile(rb"^static const uint8_t guest\[\] = \{\n(.*?)^\};$", re.MULTILINE | re.DOTALL)


# One [session](../../docs/implementation/contracts/wasm-execution.md#unute-session-comparison)
# binary for every engine. The private global carries the sum across calls.
SESSION_MODULE = bytes.fromhex(
    "0061736d 01000000"
    "010d03 60017f00 60017f017f 600000"  # record, step, start
    "021402 0168016d02010101 0168067265636f72640000"  # h.m (1,1), h.record
    "0303020102 0606017f0141000b"  # two functions, mutable i32 initialized to zero
    "07080104737465700001 080102"  # export step (1), start (2)
    "0a3302 2600"
    "2300 2000 6a 2400"  # total += delta
    "4104 2300 360200 2300 1000"  # store total at 4, call record(total)
    "2000 4100 48 0440 00 0b"  # if delta < 0 then unreachable
    "4108 2300 360200 2300 0b"  # store total at 8, return total
    "0a00 4100 2c0000 1001 1a 0b"  # start drops step(load8_s(0))
)
SESSION_RUNS = ((5, (7, 30, -2)), (-1, ()))


def session_trace() -> dict[str, object]:
    """Prescribe observations independently of either engine's execution."""
    def page(seed: int, total: int, committed: int) -> str:
        data = struct.pack("<b3xii", seed, total, committed).ljust(65536, b"\0")
        return sha256(data).hexdigest()

    def event(seed: int, total: int, previous: int, outcome: str | int) -> dict[str, object]:
        after = previous if outcome == "unreachable" else total
        return {"imports": [[total, page(seed, total, previous)]], "outcome": outcome,
                "page_sha256": page(seed, total, after)}

    return {"module_sha256": sha256(SESSION_MODULE).hexdigest(), "runs": [
        [event(5, 5, 0, "ready"), event(5, 12, 5, 12), event(5, 42, 12, 42),
         event(5, 40, 42, "unreachable")],
        [event(-1, -1, 0, "unreachable")],
    ]}


def check_session(observed: object, source: str = "observation") -> None:
    # JSON spellings keep booleans and floating-point results distinct from i32s.
    expected = session_trace()
    if not isinstance(observed, dict) or observed.keys() != expected.keys():
        raise ValueError(f"Wasm session {source} missing or malformed")
    if observed["module_sha256"] != expected["module_sha256"]:
        raise ValueError(f"Wasm session {source} module SHA-256 differs")
    if json.dumps(observed["runs"], sort_keys=True, allow_nan=False) != json.dumps(expected["runs"], sort_keys=True):
        raise ValueError(f"Wasm session {source} import trace, result, trap or page differs")


def _session_manifest() -> dict[str, object]:
    return {
        "schema_version": 1, "id": "call-and-start-traps",
        "provenance": {"kind": "local-unute-session-comparison"},
        "core": {"edition": "3.0", "required_features": ["wasm-1.0"], "numeric_profile": "DET"},
        "imports": {"h.m": {"min_pages": 1, "max_pages": 1}, "h.record": "(i32) -> ()"},
        "inputs": [{"initial_i8": seed, "step_i32": steps} for seed, steps in SESSION_RUNS],
        "expected": session_trace(),
    }


def _identity(manifest_bytes: bytes, expected: str | None) -> str:
    digest = sha256(manifest_bytes).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("fixture manifest SHA-256 differs")
    return digest


def _guest_byte(token: bytes) -> int:
    if re.fullmatch(rb"'[A-Za-z]'", token):
        return token[1]
    if re.fullmatch(rb"0|[1-9][0-9]*|0x[0-9a-fA-F]+", token):
        return int(token, 0)
    raise ValueError(f"unsupported guest byte literal: {token!r}")


def load_fixture(manifest_bytes: bytes, source_bytes: bytes, *,
                 expected_manifest_sha256: str | None = None) -> tuple[dict[str, object], bytes]:
    """Bind this rehearsal fixture to its C owner and optionally to a saved manifest identity."""
    if expected_manifest_sha256 is not None:
        _identity(manifest_bytes, expected_manifest_sha256)
    manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 1 or manifest.get("id") != "suspended-import-gc-roots"):
        raise ValueError("unsupported suspended-import fixture manifest")
    provenance = manifest.get("provenance")
    if (not isinstance(provenance, dict) or provenance.get("kind") != "local-wah-host-comparison"
            or provenance.get("resume_source_sha256") != sha256(source_bytes).hexdigest()):
        raise ValueError("fixture comparison source SHA-256 differs")

    # This reads only the fixed literal initializer in the byte owner.
    arrays = _GUEST_ARRAY.findall(source_bytes)
    if len(arrays) != 1:
        raise ValueError("expected one guest byte array in the comparison source")
    literals = re.sub(rb"//[^\n]*", b"", arrays[0]).strip().removesuffix(b",")
    module = bytes(_guest_byte(token.strip()) for token in literals.split(b","))
    if manifest.get("module_sha256") != sha256(module).hexdigest():
        raise ValueError("fixture Wasm module SHA-256 differs")
    return cast(dict[str, object], manifest), module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session", action="store_true", help="select the Wasm 1.0 call and start trap comparison")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--wasm", action="store_true", help="write the verified Wasm bytes to stdout")
    output.add_argument("--compare", type=Path, help="check an external --session observation JSON file")
    parser.add_argument("--manifest-sha256", help="require this previously recorded manifest identity")
    args = parser.parse_args(argv)
    if args.compare and not args.session:
        parser.error("--compare requires --session")
    try:
        require_supported(_ROOT)
        if args.session:
            manifest, module = _session_manifest(), SESSION_MODULE
            manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        else:
            manifest_bytes = _MANIFEST.read_bytes()
            manifest, module = load_fixture(manifest_bytes, _SOURCE.read_bytes())
        identity = _identity(manifest_bytes, args.manifest_sha256)
        if args.compare:
            check_session(json.loads(args.compare.read_text(encoding="utf-8"), object_pairs_hook=unique_object))
            print(f"ok Wasm session: observations match manifest {identity}")
        elif args.wasm:
            sys.stdout.buffer.write(module)
        else:
            print(json.dumps({"manifest_sha256": identity, "fixture": manifest}, indent=2))
    except (OSError, ValueError) as exc:
        print(f"fixture: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
