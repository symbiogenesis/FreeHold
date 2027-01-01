# SPDX-License-Identifier: Apache-2.0
"""Frozen-client offline native IR evidence and refusal controls."""

import gzip
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.retained import copy_records
from vos import (
    holdfast_handoff_census,
    holdfast_native_history,
    holdfast_native_ir,
    holdfast_native_opt,
    holdfast_native_registers,
    holdfast_native_replay,
    holdfast_native_resources,
    holdfast_native_service,
    holdfast_pin,
)
from vos import holdfast_native_execution as execution
from vos.corpus import find_root
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True
ROOT = find_root()
_REVISION = "72816185b77746ce789660e8e30a172abdb9dcce"
_NATIVE = "holdfast-native-ir-7281618-20261205"
_NATIVE_SHA = "61db18d1f4b55df817506c7ca8cb96b5b0eddaec81ed7891ad4336f19ff8a632"
_Q25BA = "holdfast-q25ba-7281618-20261205"
_Q25BA_SHA = "ad7156c9524994836e6bf558ed4d103bb54e400033f2f17e4885e3f65ef1c769"


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _write(path: Path, value: object) -> bytes:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(data)
    return data


def _read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_bytes())


def _fixture(root: Path) -> Path:
    evidence = root / holdfast_pin.EVIDENCE_REL
    source = ROOT / holdfast_pin.EVIDENCE_REL
    native = evidence / _NATIVE
    copy_records(source / _NATIVE, native)
    handoff_dir = evidence / _Q25BA
    handoff_dir.mkdir(parents=True)
    for name in ("manifest.json", "verifiedos-handoff.json.gz", "handoff-verify.json"):
        (handoff_dir / name).write_bytes(read_record(source / _Q25BA / name))
    for rel in _read(native / "input-bindings.json")["reviewed_verifiedos_inputs_sha256"]:
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dest)
    (root / "tools").mkdir()
    _write(root / holdfast_pin.PIN_FILE, {
        "schema": holdfast_pin.SCHEMA, "revision": _REVISION,
        "replays": {"q25ba": {"path": f"{_Q25BA}/manifest.json", "sha256": _Q25BA_SHA}},
    })
    return native / "manifest.json"


def _retarget_member(manifest: Path, name: str, raw: bytes) -> str:
    """Bind altered bytes exactly as the producer would, to exercise deeper checks."""
    doc = _read(manifest)
    entry = doc["files"][name]
    stored = raw
    if entry["encoding"] == "gzip":
        stored = gzip.compress(raw, mtime=0)
        entry.update(stored_sha256=_sha(stored), stored_bytes=len(stored))
    (manifest.parent / name).write_bytes(stored)
    entry.update(sha256=_sha(raw), bytes=len(raw))
    return _sha(_write(manifest, doc))


def _mutate_report(manifest: Path, mutate: Callable[[dict[str, Any]], object]) -> str:
    report = _read(manifest.parent / "native-stage0-ir.json")
    mutate(report)
    raw = (json.dumps(report, sort_keys=True) + "\n").encode()
    _retarget_member(manifest, "native-stage0-ir.json", raw)
    bindings = _read(manifest.parent / "input-bindings.json")
    bindings["report_sha256"] = _sha(raw)
    observations = _read(manifest.parent / "native-observations.json")
    observations["report_sha256"] = _sha(raw)
    obs_raw = json.dumps(observations).encode()
    _retarget_member(manifest, "native-observations.json", obs_raw)
    bindings["observations_sha256"] = _sha(obs_raw)
    return _retarget_member(manifest, "input-bindings.json", json.dumps(bindings).encode())


def _mutate_observations(manifest: Path, mutate: Callable[[dict[str, Any]], object]) -> str:
    """Change both reports consistently so arithmetic checks must decide."""
    observations = _read(manifest.parent / "native-observations.json")
    mutate(observations["clients"]["first_slice"])
    report = _read(manifest.parent / "native-stage0-ir.json")
    report["clients"] = observations["clients"]
    report_raw = json.dumps(report).encode()
    _retarget_member(manifest, "native-stage0-ir.json", report_raw)
    observations["report_sha256"] = _sha(report_raw)
    raw = json.dumps(observations).encode()
    _retarget_member(manifest, "native-observations.json", raw)
    bindings = _read(manifest.parent / "input-bindings.json")
    bindings["report_sha256"] = _sha(report_raw)
    bindings["observations_sha256"] = _sha(raw)
    return _retarget_member(manifest, "input-bindings.json", json.dumps(bindings).encode())


def _refuse(root: Path, manifest: Path, digest: str, pattern: str) -> None:
    try:
        holdfast_native_ir.verify_active(root, manifest, digest)
    except ValueError as error:
        ensure(re.search(pattern, str(error)) is not None, f"expected {pattern!r}, got {error}")
        return
    raise AssertionError(f"unexpectedly accepted {pattern}")


def _exact_replay() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        result = holdfast_native_ir.verify_active(root, manifest, _NATIVE_SHA)
        ensure(result["revision"] == _REVISION and result["theorems"] == 8
               and result["refusal_controls"] == 5, "bound native inventory")
        ensure(result["proof_replayed"] is False and result["production_admission"] is False
               and result["source_interpretation_checked"] is False and result["interim_compiler_retired"] is False,
               "offline evidence is not source/target or resident acceptance")
        ensure(result["raw_ir_rechecked"] is False, "offline reader must not claim raw IR recheck")
        ensure("development_execution" not in result, "offline reader cannot report IR execution")
        clients: Any = result["clients"]
        ensure(clients["first_slice"]["runtime_nodes"] == 239 and clients["first_slice"]["erased_ghost_nodes"] == 3
               and clients["copy_service"]["runtime_nodes"] == 1023
               and clients["copy_service"]["erased_ghost_nodes"] == 0, "independent node/erasure counts")


def _identity_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        _refuse(root, manifest, "0" * 64, "manifest SHA-256 mismatch")
        binding = _read(manifest.parent / "input-bindings.json")
        binding["sources_sha256"]["tools/rocq/native_stage0_ir.v"] = "0" * 64
        forged = _retarget_member(manifest, "input-bindings.json", json.dumps(binding).encode())
        _refuse(root, manifest, forged, "source/target/receipt binding")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        path = root / "docs/hardware/isa-profile.md"
        live = holdfast_native_ir.active_inputs(root)["reviewed_verifiedos_inputs_sha256"]
        ensure(live["docs/hardware/isa-profile.md"] == _sha(path.read_bytes()),
               "new receipts must bind the current profile bytes")
        path.write_bytes(path.read_bytes() + b"\n")
        _refuse(root, manifest, _NATIVE_SHA, "source/target/receipt binding")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        binding = _read(manifest.parent / "input-bindings.json")
        binding["reviewed_verifiedos_inputs_sha256"]["docs/hardware/isa-profile.md"] = "0" * 64
        forged = _retarget_member(manifest, "input-bindings.json", json.dumps(binding).encode())
        _refuse(root, manifest, forged, "source/target/receipt binding")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        pin_path = root / holdfast_pin.PIN_FILE
        pin = _read(pin_path)
        pin["revision"] = "f" * 40
        _write(pin_path, pin)
        _refuse(root, manifest, _NATIVE_SHA, "exact checked development producer")


def _profile_editions() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        binding = _read(manifest.parent / "input-bindings.json")
        key = "reviewed_verifiedos_inputs_sha256"
        profile = "docs/hardware/isa-profile.md"
        # A real profile from a different retained producer is still a substitution.
        for other in (holdfast_native_ir._AFTER_RENAME, holdfast_native_ir._VECTOR_MATRIX_COMPARISON):
            binding[key][profile] = other
            forged = _retarget_member(manifest, "input-bindings.json", json.dumps(binding).encode())
            _refuse(root, manifest, forged, "source/target/receipt binding")

        # The same reader must accept a newly bound receipt for the live bytes.
        binding[key][profile] = _sha((root / profile).read_bytes())
        fresh = _retarget_member(manifest, "input-bindings.json", json.dumps(binding).encode())
        holdfast_native_ir.verify_active(root, manifest, fresh)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        inputs, packet, files = holdfast_native_ir._active_bundle(root)
        # Keep the same observation schema while changing the claimed producer.
        inputs["holdfast_revision"] = "3476540ad1f9ecd85de367dc329e21ab4ba3855c"
        binding = _read(manifest.parent / "input-bindings.json")
        binding["holdfast_revision"] = inputs["holdfast_revision"]
        forged = _retarget_member(manifest, "input-bindings.json", json.dumps(binding).encode())
        with patch.object(holdfast_native_ir, "_active_bundle", return_value=(inputs, packet, files)):
            _refuse(root, manifest, forged, "source/target/receipt binding")


def _abi_references() -> None:
    reader = holdfast_native_ir
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        live = reader.active_inputs(root)["reviewed_verifiedos_inputs_sha256"]
        old = _read(manifest.parent / "input-bindings.json")["reviewed_verifiedos_inputs_sha256"]
        abi = reader._ABI
        ensure(live[abi] == reader._CHERIASM_ABI and old[abi] == reader._PRE_CHERIASM_ABI, "ABI fixtures changed")
        ensure(reader._reviewed_target(_REVISION, live, old) == old, "reviewed assembler references rejected")
        for rev in (holdfast_handoff_census.SENTRY_REVISION, "f" * 40):
            ensure(reader._reviewed_target(rev, live, old)[abi] == live[abi], "unreviewed ABI substitution")
        path = root / abi
        path.write_bytes(path.read_bytes() + b"\n")
        _refuse(root, manifest, _NATIVE_SHA, "source/target/receipt binding")


def _staging_rejects_mixed_source() -> None:
    from vos import holdfast_native_replay as replay

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _fixture(root)
        pin_path = root / holdfast_pin.PIN_FILE
        _write(pin_path, _read(pin_path) | {"menhir_fork_revision": "a" * 40})

        def emit_other_source(
            _repo: Path, _revision: str, _menhir: str, work: Path, *, prepared: bool, native_staged: bool,
        ) -> None:
            ensure(not prepared and not native_staged, "fresh export unexpectedly skipped clients")
            source = work / "source/examples"
            source.mkdir(parents=True)
            (source / "first_slice.hf").write_text("substituted source", encoding="utf-8")

        with (patch.object(replay.env, "lane_of", return_value="fixture"),
              patch.object(replay.env, "lane_root", return_value=root / "guest"),
              patch.object(replay, "emit", emit_other_source)):
            try:
                replay.stage(root, root / "holdfast")
            except ValueError as error:
                ensure("verified Q25ba handoff: examples/first_slice.hf" in str(error), str(error))
            else:
                raise AssertionError("native IR staging accepted a substituted input")
        ensure(not (root / "out").exists(), "refused native IR inputs published staging files")


def _summary_refusals() -> None:
    for pattern, mutate in (
        ("theorem inventory", lambda d: d["theorems"].pop()),
        ("refusal inventory", lambda d: d["negative_controls"].pop()),
        ("rule inventory", lambda d: d["rule_families"].append("unreviewed")),
        ("zero-axiom development", lambda d: d.update(axioms=["unreviewed"])),
        ("zero-axiom development", lambda d: d.update(production_admission=True)),
        ("zero-axiom development", lambda d: d.update(interim_compiler_retired=True)),
        ("zero-axiom development", lambda d: d.update(rocq_verified=1)),
        ("report summary", lambda d: d["clients"]["first_slice"]["census"].update(total_nodes=238)),
        ("report summary", lambda d: d["clients"]["first_slice"]["purecap_frame_check"].update(total_cap_slots=9)),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _fixture(root)
            _refuse(root, manifest, _mutate_report(manifest, mutate), pattern)


def _observation_refusals() -> None:
    for pattern, mutate in (
        ("observed node total", lambda d: d["census"].update(total_nodes=238)),
        ("ghost site count", lambda d: d.update(erased_proof_site_count=4)),
        ("function inventory", lambda d: d["function_names"].pop()),
        ("observed family count", lambda d: d["census"]["family_counts"].update(value=True)),
        ("observed frame check", lambda d: d["purecap_frame_check"].update(passed=False)),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _fixture(root)
            _refuse(root, manifest, _mutate_observations(manifest, mutate), pattern)


def _raw_reader_synthetic_controls() -> None:
    """Local raw-reader coverage without redistributing emitted HoldFast IR."""
    names = ["WritePacket8", "PrepareSliceHeader", "CopyPacketToDst", "ComputePacketChecksum",
             "PrepareAndValidatePacket"]
    families = ["value", "read", "write", "capability", "sequence", "branch", "loop", "frame", "call"]
    header = {"schema": 1, "scope": "holdfast-native-stage0-ir-v1", "module": "HoldFast.FirstSlice",
              "source_path": "examples/first_slice.hf", "source_sha256": "1" * 64}
    functions: list[dict[str, Any]] = [
        {"name": name, "frame": {"op": "frame", "rule_family": "frame", "site_id": str(index),
                                "function": name, "dynamic_allocation": False,
                                "integer_capability_spills": 0, "spill_slots": []}}
        for index, name in enumerate(names)
    ]
    ir = header | {"functions": functions}
    erasure = {"byte_identical": True, "erased_ir_sha256": _sha(
        json.dumps(ir, sort_keys=True, separators=(",", ":")).encode("ascii")), "ghost_nodes_removed": 0}
    census = {"closed_families": families, "family_counts": dict.fromkeys(families, 0) | {"frame": 5},
              "total_nodes": 5, "unknown_sites": []}
    frames = {"passed": True, "dynamic_allocation_sites": [], "integer_capability_spill_sites": [],
              "functions_checked": 5, "total_cap_slots": 0, "total_int_slots": 0}
    doc: dict[str, Any] = header | {"functions": functions, "erased_proof_declarations": [], "erased_proof_sites": [],
                    "pre_erasure_ir": deepcopy(ir), "erased_ir": deepcopy(ir), "census": census,
                    "pre_erasure_census": census, "proof_erasure": erasure, "purecap_frame_check": frames}
    summary = {key: doc[key] for key in ("module", "source_path", "source_sha256", "census",
                                        "pre_erasure_census", "proof_erasure", "purecap_frame_check")}
    summary.update(function_names=names, function_count=5, erased_proof_declaration_count=0,
                   erased_proof_site_count=0)
    holdfast_native_ir._validate_client("first_slice", doc, summary, "1" * 64)
    for field, val, pattern in (
        ("op", "unreviewed", "unknown Stage 0 operation"),
        ("source_note", "altered", "proof erasure"),
    ):
        changed = deepcopy(doc)
        changed["pre_erasure_ir"]["functions"][0]["frame"][field] = val
        try:
            holdfast_native_ir._validate_client("first_slice", changed, summary, "1" * 64)
        except ValueError as error:
            ensure(pattern in str(error), f"expected {pattern!r}, got {error}")
        else:
            raise AssertionError(f"unexpectedly accepted {pattern}")


def _call_frame_controls() -> None:
    def slot(name: str, index: int, kind: str, rep: str) -> dict[str, Any]:
        return {"name": name, "slot": index, "slot_kind": kind, "type": rep}

    dst = slot("dst", 0, "cap", "Span")
    src = slot("src", 1, "cap", "Span")
    length = slot("length", 2, "int", "usize")
    borrow = {"op": "cap_borrow", "mode": "ref", "expr": {"op": "var", "name": "dst"}}
    call = {"op": "call_static", "callee": "Copy", "args": [borrow], "preserves_caller_frame": True}
    spill = {"op": "cap_spill", "src": "src", "slot_kind": "cap", "slot": 1}
    caller = {"name": "Caller", "parameters": [dst | {"mode": "ref"}],
              "frame": {"spill_slots": [dst, src, length], "body": [spill, call]}}
    callee = {"name": "Copy", "parameters": [dst | {"mode": "ref"}], "frame": {"spill_slots": [dst]}}
    functions: list[dict[str, Any]] = [caller, callee]
    measured = holdfast_native_ir._call_frames(functions)
    ensure(measured["Caller"] == {"parameters": [{"mode": "ref", "slot_kind": "cap"}], "callees": {"Copy": 1},
                                  "argument_modes": {"byval": 0, "in": 0, "ref": 1}},
           "static call and formal slot are retained from the IR")
    # Every mutation preserves the original number of call and frame nodes.
    for error, mutate in (
        ("unresolved static", lambda _f, _s, c: c.update(callee="Absent")),
        ("caller-frame contract", lambda _f, _s, c: c.update(preserves_caller_frame=1)),
        ("static call arity", lambda _f, _s, c: c.update(args=[])),
        ("borrow mode", lambda _f, _s, c: c["args"][0].update(mode="in")),
        ("read-only parameter", lambda f, _s, _c: f["parameters"][0].update(mode="in")),
        ("slot or representation", lambda _f, _s, c: c["args"][0]["expr"].update(name="length")),
        ("slot or representation", lambda _f, _s, c: c["args"][0]["expr"].update(name="absent")),
        ("parameter frame binding", lambda f, _s, _c: f["parameters"][0].update(slot=1)),
        ("frame slot representation", lambda f, _s, _c: f["frame"]["spill_slots"][0].update(slot_kind="int")),
        ("named assignment or spill slot", lambda _f, s, _c: s.update(slot=0)),
        ("named assignment or spill slot", lambda _f, s, _c: s.pop("slot")),
        ("named assignment or spill slot", lambda _f, s, _c: s.update(slot=True)),
    ):
        changed = deepcopy(functions)
        spill_node, call_node = changed[0]["frame"]["body"]
        mutate(changed[0], spill_node, call_node)
        try:
            holdfast_native_ir._call_frames(changed)
        except ValueError as exc:
            ensure(error in str(exc), f"expected {error!r}, got {exc}")
        else:
            raise AssertionError(f"accepted altered call/frame input: {error}")

    for targets in (["Caller", "Copy"], ["Copy", "Caller"]):
        changed = deepcopy(functions)
        changed[0]["frame"]["body"][1]["callee"] = targets[0]
        changed[1]["frame"]["body"] = [deepcopy(call) | {"callee": targets[1]}]
        try:
            holdfast_native_ir._call_frames(changed)
        except ValueError as exc:
            ensure("static call graph contains a cycle" in str(exc), str(exc))
        else:
            raise AssertionError("accepted recursive call graph")


def _frame_bounds() -> None:
    def function(kinds: str, *calls: str) -> dict[str, Any]:
        slots = [{"slot_kind": kind} for kind in kinds.split()]
        body = [{"op": "call_static", "callee": target} for target in calls]
        return {"frame": {"spill_slots": slots, "body": body}}

    functions = {
        "Caller": function("int", "A", "A", "B"),
        "A": function("cap", "Leaf"),
        "B": function("int int int"),
        "Leaf": function("cap"),
    }
    bounds = holdfast_native_ir._frame_bounds(functions)
    ensure(bounds["Caller"] == {"frames": 3, "slots": 4, "cap_slots": 2, "int_slots": 4},
           "repeated calls reuse depth and independent maxima can follow different branches")
    ensure(bounds["Leaf"] == {"frames": 1, "slots": 1, "cap_slots": 1, "int_slots": 0},
           "a leaf needs only its own frame")
    functions["Leaf"] = function("cap", "Caller")
    _reject_execution(lambda: holdfast_native_ir._frame_bounds(functions), "contains a cycle")


def _finite_range_shapes() -> None:
    slots = [
        {"name": "i", "slot": 0, "slot_kind": "int", "type": "usize"},
        {"name": "count", "slot": 1, "slot_kind": "int", "type": "u32"},
        {"name": "span", "slot": 2, "slot_kind": "cap", "type": "Span"},
    ]
    loop: dict[str, Any] = {"op": "loop_bounded", "rule_family": "loop", "site_id": "loop", "span": [0, 1],
                            "iter": "i", "start": {"op": "const_nat", "literal": "0"},
                            "end": {"op": "var", "name": "count"}, "bounded": True,
                            "bound_kind": "finite_range", "loans_restored_per_iter": True,
                            "body": {"op": "seq", "stmts": []}}
    for bound in (loop["end"], {"op": "const_nat", "literal": "4"},
                  {"op": "read_field", "target": {"op": "var", "name": "span"}, "field": "Length"}):
        functions = [{"frame": {"spill_slots": slots, "body": loop | {"end": bound}}}]
        holdfast_native_ir._loop_shapes(functions, {"functions": functions})

    for pattern, alter in (
        ("finite range or per-iteration", lambda d: d.update(bounded=1)),
        ("finite range or per-iteration", lambda d: d.update(bound_kind="decreases_measure")),
        ("finite range or per-iteration", lambda d: d.update(loans_restored_per_iter=False)),
        ("finite range loop shape", lambda d: d.pop("end")),
        ("finite range iterator", lambda d: d.update(iter="span")),
        ("natural literal", lambda d: d["start"].update(literal=True)),
        ("named frame slot", lambda d: d["end"].update(name="absent")),
        ("unsigned integer slot", lambda d: d["end"].update(name="span")),
        ("finite range body", lambda d: d["body"].update(stmts=None)),
    ):
        changed = deepcopy(loop)
        alter(changed)
        functions = [{"frame": {"spill_slots": slots, "body": changed}}]
        try:
            holdfast_native_ir._loop_shapes(functions, {"functions": functions})
        except ValueError as exc:
            ensure(pattern in str(exc), f"expected {pattern!r}, got {exc}")
        else:
            raise AssertionError(f"accepted invalid finite range shape: {pattern}")

    functions = [{"frame": {"spill_slots": slots, "body": {"op": "seq", "stmts": []}}}]
    try:
        holdfast_native_ir._loop_shapes(functions, {"functions": functions, "unplaced_loop": loop})
    except ValueError as exc:
        ensure("loop frame census" in str(exc), str(exc))
    else:
        raise AssertionError("accepted loop outside a function body")


def _call_frame_observations() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        with patch.object(holdfast_native_ir, "_LEGACY_REVISIONS", frozenset()):
            _refuse(root, manifest, _NATIVE_SHA, "native observation schema")
        bindings = _read(manifest.parent / "input-bindings.json")
        obs = _read(manifest.parent / "native-observations.json")
        frames: dict[str, dict[str, Any]] = {}
        for client, info in obs["clients"].items():
            names = info["function_names"]
            frames[client] = {name: {"parameters": [{"mode": "byval", "slot_kind": "int"}], "callees": {},
                                     "argument_modes": {"byval": 0, "in": 0, "ref": 0}} for name in names}
            count = info["census"]["family_counts"]["call"]
            frames[client][names[0]]["callees"] = {names[1]: count}
            frames[client][names[0]]["argument_modes"]["byval"] = count
        obs.update(schema=holdfast_native_ir._OBSERVATION_SCHEMA, call_frames=frames)

        def retarget() -> str:
            raw = json.dumps(obs).encode()
            _retarget_member(manifest, "native-observations.json", raw)
            bindings["observations_sha256"] = _sha(raw)
            return _retarget_member(manifest, "input-bindings.json", json.dumps(bindings).encode())

        checked: Any = holdfast_native_ir.verify_active(root, manifest, retarget())
        ensure(checked["clients"]["copy_service"]["static_calls"] == 48, "offline call count agrees with call census")
        packet_frames = frames["first_slice"]
        packet_frames["WritePacket8"]["callees"] = {"PrepareSliceHeader": 1}
        packet_frames["WritePacket8"]["argument_modes"]["byval"] = 1
        packet_frames["PrepareSliceHeader"]["callees"] = {"WritePacket8": 1}
        packet_frames["PrepareSliceHeader"]["argument_modes"]["byval"] = 1
        _refuse(root, manifest, retarget(), "static call graph contains a cycle")
        packet_frames["PrepareSliceHeader"]["callees"] = {}
        packet_frames["PrepareSliceHeader"]["argument_modes"]["byval"] = 0
        packet_frames["WritePacket8"]["argument_modes"]["byval"] = 2
        frames["first_slice"]["WritePacket8"]["callees"] = {"PrepareSliceHeader": 1}
        _refuse(root, manifest, retarget(), "observed static call argument modes")
        frames["first_slice"]["WritePacket8"]["argument_modes"]["byval"] = 1
        _refuse(root, manifest, retarget(), "observed static call census")
        frames["first_slice"]["WritePacket8"]["callees"] = {"undeclared": 2}
        _refuse(root, manifest, retarget(), "observed static call edge")
        del frames["first_slice"]
        _refuse(root, manifest, retarget(), "call frame client inventory")


def _reject_execution(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason!r}, got {error}")
    else:
        raise AssertionError(f"accepted invalid IR execution: {reason}")


def _pilot_replay_identity() -> None:
    handoff = {"git_revision": "a" * 40, "manifest_sha256": "b" * 64}
    raw = json.dumps(handoff).encode()
    clients = {"first_slice": _sha(b"packet"), "copy_service": _sha(b"copy")}
    projection = b"projected input"
    slots = {"projection_sha256": _sha(projection), "accepted": True}
    encoded = (json.dumps(slots, sort_keys=True, indent=2) + "\n").encode()
    files = {"handoff/handoff.json": _sha(raw), "packet-ir.json": clients["first_slice"],
             "copy-ir.json": clients["copy_service"], "copy-slots.json": _sha(encoded),
             "emitted_slots.v": _sha(projection)}
    review = {**handoff, "schema": 1, "scope": "holdfast-freehold-pilot-review",
              "slot_projection_sha256": _sha(projection), "files_sha256": files}
    expected = holdfast_native_ir._pilot_inputs(review, handoff, raw)
    with tempfile.TemporaryDirectory() as tmp:
        pilot, work = Path(tmp), Path(tmp) / "native"
        work.mkdir()
        originals = {"packet-ir.json": b"packet", "copy-ir.json": b"copy", "copy-slots.json": encoded,
                     "emitted_slots.v": projection}
        take = holdfast_native_replay._stage_pilot
        _reject_execution(lambda: take(pilot, {}, work), "pilot inventory")
        for name, content in originals.items():
            (pilot / name).write_bytes(content)
        for name in originals:
            _reject_execution(lambda n=name: take(pilot, expected | {n: "0" * 64}, work), f"review: {name}")
            ensure(not list(work.iterdir()), "partial pilot exports staged after refusal")
        take(pilot, expected, work)
        ensure({p.name: p.read_bytes() for p in work.iterdir()} == {
            "first_slice-ir.json": b"packet", "copy_service-ir.json": b"copy",
            "native-slots.json": encoded, "emitted_slots.v": projection,
        }, "pilot bytes changed during transfer")
    check = holdfast_native_ir._check_pilot
    check(expected, clients, slots)
    check(expected, clients, slots, raw_slots=encoded, projection=projection)
    for name in ("copy-ir.json", "packet-ir.json", "copy-slots.json", "emitted_slots.v"):
        _reject_execution(lambda n=name: check(expected | {n: "0" * 64}, clients, slots), "pilot native outputs")
    _reject_execution(lambda: check(expected, clients, slots | {"accepted": False}), "pilot native outputs")
    _reject_execution(lambda: check(expected, clients, slots, raw_slots=encoded.strip(), projection=projection),
                      "slot report bytes")
    _reject_execution(lambda: check(expected, clients, slots, raw_slots=encoded, projection=projection + b"\n"),
                      "projected Rocq input")
    _reject_execution(lambda: holdfast_native_ir._pilot_inputs(review, handoff, raw + b"\n"), "pilot identity")
    _reject_execution(lambda: holdfast_native_ir._pilot_inputs(review | {"git_revision": "c" * 40}, handoff, raw),
                      "pilot identity")
    del files["copy-slots.json"]
    _reject_execution(lambda: holdfast_native_ir._pilot_inputs(review, handoff, raw), "native pilot digest")


def _client_proof_identity() -> None:
    revision = holdfast_handoff_census.PACKET_SUCCESS_REVISION
    sources = {"examples/first_slice.hf": _sha(b"packet"), "examples/copy_service.hf": _sha(b"service")}
    clients = {"first_slice": {"erased_ir_sha256": _sha(b"packet IR")},
               "copy_service": {"erased_ir_sha256": _sha(b"copy IR")}}
    proofs: dict[str, Any] = {
        "packet": {
            "functions": ["ComputePacketChecksum", "CopyPacketToDst", "PrepareAndValidatePacket"],
            "theorems": ["validator_execution", "classifier_agrees", "authored_execution", "destination_bytes",
                         "untouched_frame", "packet_unchanged", "view_authority"],
        },
        "payload": {
            "function": "CopyStagedPrefix", "fragments": ["Submit payload copy", "Take payload call"],
            "theorems": ["copy_loop", "submit_copy", "take_copy", "round_trip", "short_stage", "short_destination"],
        },
    }
    projections = {"packet": ("first_slice", _sha(b"packet")), "payload": ("copy_service", _sha(b"payload"))}
    with tempfile.TemporaryDirectory() as tmp, patch.object(holdfast_native_ir, "_PROJECTIONS", projections):
        work = Path(tmp)
        for kind, (name, digest) in projections.items():
            proofs[kind].update(
                scope=f"stage0-schema2-{kind}-replay", accepted=True, production_admission=False, axioms=[],
                source_sha256=sources[f"examples/{name}.hf"], erased_ir_sha256=clients[name]["erased_ir_sha256"],
                projection_sha256=digest,
            )
            (work / f"emitted_{kind}.v").write_bytes(kind.encode())
            _write(work / f"native-{kind}.json", proofs[kind])

        def check() -> dict[str, object]:
            reports = holdfast_native_ir._read_client_proofs(work, revision)
            return holdfast_native_ir._client_proofs(reports, sources, clients, revision)

        ensure(check() == {"packet_theorems": 7, "payload_theorems": 6, "packet_projection_sha256": _sha(b"packet"),
                           "payload_projection_sha256": _sha(b"payload")}, "both native proofs are required")
        for kind, other in (("packet", "payload"), ("payload", "packet")):
            report = proofs[kind]
            src = work / f"emitted_{kind}.v"
            src.write_bytes(other.encode())
            _reject_execution(check, f"projected {kind} input")
            src.write_bytes(kind.encode())
            for field, replacement in (
                ("accepted", 1), ("axioms", ["unexpected"]), ("production_admission", True),
                ("projection_sha256", proofs[other]["projection_sha256"]),
                ("erased_ir_sha256", proofs[other]["erased_ir_sha256"]),
                ("source_sha256", proofs[other]["source_sha256"]),
                ("theorems", report["theorems"][:-1]), ("scope", proofs[other]["scope"]),
                ("fragments", ["Take payload call"]), ("full_machine_refinement_closed", True),
            ):
                _write(work / f"native-{kind}.json", report | {field: replacement})
                _reject_execution(check, f"native {kind} proof")
            _write(work / f"native-{kind}.json", report)
            _reject_execution(lambda k=kind: holdfast_native_ir._client_proofs({k: proofs[k]}, sources, clients, revision),
                              "proof inventory")


def _service_identity() -> None:
    baseline = ROOT / holdfast_pin.EVIDENCE_REL / "holdfast-native-ir-36bfa91-20261227"
    observations = holdfast_native_ir._json(read_record(baseline / "native-observations.json"), "native fixture")
    inputs = holdfast_native_ir._json(read_record(baseline / "input-bindings.json"), "native bindings")
    sources = inputs["sources_sha256"]
    clients = {name: client["proof_erasure"] for name, client in observations["clients"].items()}
    current = observations["client_proofs"]
    report = current["service"]
    previous = {name: proof for name, proof in current.items() if name != "service"}
    latest = holdfast_handoff_census.PACKET_INSTANCE_REVISION

    def check(reports: object, revision: str = latest) -> dict[str, object]:
        return holdfast_native_ir._client_proofs(reports, sources, clients, revision)

    ensure(inputs["holdfast_revision"] == latest, "wrong service proof fixture")
    ensure(check(current)["service_theorems"] == 20 and len(report["functions"]) == 19,
           "service theorem or function coverage changed")
    for revision in (latest, "b" * 40):
        _reject_execution(lambda rev=revision: check(previous, rev), "proof inventory")
    _reject_execution(lambda: check(current, holdfast_handoff_census.PACKET_SUCCESS_REVISION), "proof inventory")
    for key, replacement in (
        ("scope", previous["payload"]["scope"]), ("axioms", ["unproved"]), ("accepted", 1),
        ("production_admission", True), ("projection_sha256", observations["slot_replay"]["projection_sha256"]),
        ("source_sha256", "0" * 64), ("erased_ir_sha256", clients["first_slice"]["erased_ir_sha256"]),
        ("theorems", report["theorems"][:-1]), ("functions", report["functions"][::-1]),
    ):
        changed = previous | {"service": report | {key: replacement}}
        _reject_execution(lambda altered=changed: check(altered), "native service proof")


def _trace_inputs() -> None:
    # Cross a string chunk boundary immediately before a JSON quote.
    erased = b'{"name":"' + b"x" * 247 + b'"}'
    unit = (b'Definition client_json := String.concat "" [\n"{""name"":""' + b"x" * 247
            + b'";\n"""}"].\nTheorem projected_frames :')
    holdfast_native_ir._frame_input(unit, erased)
    for mutant in (unit.replace(b"xx", b"xy", 1), unit + unit, unit.replace(b'"""}', b'""}')):
        _reject_execution(lambda bad=mutant: holdfast_native_ir._frame_input(bad, erased), "embed different")
    call = {"input": "1122", "before": "a5", "case": "probe"}
    before = "; ".join(map(str, bytes(64) + b"\xa5" + bytes(63) + b"\x11\x22" + bytes(6)))
    row = f"  run_packet [{before}] 1 128 2 = Some [Read 128 17; Read 128 17; Write 64 17].".encode()
    events = {"probe": [("R", 128, 17), ("R", 128, 17), ("W", 64, 17)]}
    holdfast_native_ir._packet_equations(row, [call], events)
    for altered in (row.replace(b"Read 128 17; ", b"", 1), row.replace(b"165", b"164"), row.replace(b"2 =", b"1 =")):
        _reject_execution(lambda bad=altered: holdfast_native_ir._packet_equations(bad, [call], events), "equation")


def _prepared_native() -> None:
    _stage_qualifications(holdfast_handoff_census.SENTRY_REVISION, optimizer=False)
    _stage_qualifications(holdfast_handoff_census.ROUNDTRIP_REVISION, optimizer=True)


def _stage_qualifications(revision: str, *, optimizer: bool) -> None:
    producer = holdfast_native_replay.replay
    take = holdfast_native_replay._stage_native
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        work = directory / "work"
        work.mkdir()
        stage = holdfast_native_replay.stage
        _reject_execution(lambda: stage(work, work, prepared_native=directory), "--prepared-native-sha256")
        _reject_execution(lambda: stage(work, work, prepared_native_sha256="a" * 64), "--prepared-native")
        _reject_execution(lambda: stage(work, work, prepared_native=directory, prepared_native_sha256="a" * 64),
                          "--prepared-pilot")
        inventory: tuple[str, ...] = (
            "copy-ir.json", "copy_service-frames.v", "first_slice-frames.v", "native-packet.json",
            "native-payload.json", "native-service.json", "native-stage0-ir.json", "packet-ir.json",
        )
        if optimizer:
            inventory = tuple(sorted((*inventory, "native-opt.json")))
        body = "".join(f"{_sha(name.encode())}  {name}\n" for name in inventory)
        digest = _sha(f"{revision}\n{body}".encode())
        _reject_execution(lambda: take(directory, digest, revision, work), "missing or redirected")
        for name in inventory:
            (directory / name).write_bytes(name.encode())
        for client, name in (("first_slice", "packet-ir.json"), ("copy_service", "copy-ir.json")):
            (work / f"{client}-ir.json").write_bytes(name.encode())
        _reject_execution(lambda: take(directory, digest, holdfast_handoff_census.PACKET_EXECUTION_REVISION, work),
                          "annotated frame proofs")
        _reject_execution(lambda: take(directory, _sha(body.encode()), revision, work), "reviewed digest")
        for name in inventory:
            (directory / name).write_bytes(b"changed")
            expected = "differs from pilot" if name in ("copy-ir.json", "packet-ir.json") else "reviewed digest"
            _reject_execution(lambda: take(directory, digest, revision, work), expected)
            (directory / name).write_bytes(name.encode())
        ensure(len(list(work.iterdir())) == 2, "partial prepared proofs after refusal")
        take(directory, digest, revision, work)
        for name in inventory[1:-1]:
            ensure((work / name).read_bytes() == name.encode(), "prepared native bytes changed")
        with (
            patch.object(producer, "prepare_holdfast_clone", return_value=(work, work)),
            patch.object(producer, "_run_holdfast_cli") as cli,
            patch.object(producer, "_run_holdfast_probe", return_value={}) as probe,
        ):
            holdfast_native_replay.emit(work, revision, "unused", work, prepared=True, native_staged=True)
            ensure(not cli.called, "prepared native replay repeated a qualification")
            ensure(probe.call_count == 5, "prepared native replay lost a schema 1 export or projection")


def _copy_service_receipts() -> None:
    """Retarget the manifest after replacing a live history with a different, valid digest."""
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    route = holdfast_pin.route_replays(ROOT, holdfast_pin.load_pin(ROOT))
    if route is None or not holdfast_handoff_census.requires_packet_verdict(route["revision"]):
        return
    ir, run = route["native_ir"], route["native_execution"]
    offline = holdfast_native_ir.verify_active(ROOT, evidence / ir["path"], ir["sha256"])
    with tempfile.TemporaryDirectory() as tmp:
        manifest = Path(tmp) / "execution" / "manifest.json"
        copy_records((evidence / run["path"]).parent, manifest.parent)

        def verify(digest: str) -> dict[str, object]:
            return holdfast_native_ir.verify_retained_execution(ROOT, manifest, digest, verification=offline)

        live = _read(manifest.parent / "verification.json")
        service = live["development_execution"]["copy_service"]
        ensure(verify(run["sha256"])["copy_service"] == service, "missing active service histories")
        for name, field, other in (
            ("interleaved", "cases_sha256", "round_trip"),
            ("interleaved", "arena_accesses_sha256", "round_trip"),
            ("authority", "trace_sha256", "live_id"),
        ):
            altered = deepcopy(live)
            altered["development_execution"]["copy_service"][name][field] = service[other][field]
            digest = _retarget_member(manifest, "verification.json", json.dumps(altered).encode())
            _reject_execution(lambda sha=digest: verify(sha), "coverage")


def _optimizer_proofs() -> None:
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    route = holdfast_pin.route_replays(ROOT, holdfast_pin.load_pin(ROOT))
    if route is None:
        raise AssertionError("missing native route")
    native = (evidence / route["native_ir"]["path"]).parent
    observed = json.loads(read_record(native / "native-observations.json"))
    if not holdfast_handoff_census.requires_packet_roundtrip(route["revision"]):
        ensure("optimizer" not in observed, "earlier native route claims optimizer coverage")
        return
    sources = json.loads(read_record(native / "input-bindings.json"))["sources_sha256"]
    execution = json.loads(read_record((evidence / route["native_execution"]["path"]).with_name("verification.json")))
    frames = observed["call_frames"]
    allocated = holdfast_handoff_census.requires_packet_handoff(route["revision"])
    windows = holdfast_handoff_census.requires_packet_schedule(route["revision"])
    routes = holdfast_handoff_census.requires_packet_verdict(route["revision"])
    linked = holdfast_handoff_census.requires_packet_storage(route["revision"])

    def verify(value: dict[str, Any]) -> dict[str, Any]:
        return holdfast_native_opt.verify(
            value, sources, observed["client_proofs"], execution["clients"], frames, allocated=allocated, windows=windows,
            routes=routes, linked=linked,
        )

    report = observed["optimizer"]
    ensure(verify(report) == execution["optimizer"], "native optimizer execution binding")
    if windows:
        _incremental_proofs(report, verify)
    if routes:
        _route_proofs(report, verify)
    if linked:
        _linked_proofs(report, verify)
    changes: tuple[Callable[[dict[str, Any]], object], ...] = (
        lambda r: r.update(production_admission=True),
        lambda r: r.update(rocq_verified=1),
        lambda r: r.update(translation_verified=False),
        lambda r: r.update(axioms=["unreviewed"]),
        lambda r: r["pipeline_sha256"].pop("native_stage0_inline.v"),
        lambda r: r["pipeline_theorems"].remove("StagePipeline.publication"),
        lambda r: r["clients"]["copy_service"].update(depth=4096),
        lambda r: r["clients"]["first_slice"].update(input_ir_sha256=r["clients"]["first_slice"]["optimized_ir_sha256"]),
        lambda r: r["clients"]["copy_service"]["projected_functions"].remove("ViewValid"),
        lambda r: r["clients"]["first_slice"]["rewrites_by_pass"].update(ghost_erasure=2),
        lambda r: r.update(checksum_offsets=[4, 6, 5, 7]),
        lambda r: r.update(view_valid_frame_peak=[2, 2]),
        lambda r: r["slot_index"][0]["callers"].pop(),
        lambda r: r["slot_index"][1].update(ir_sha256=r["slot_index"][0]["ir_sha256"]),
        lambda r: r["slot_index"][1].update(decision="eliminated"),
        lambda r: r["slot_index"][1]["index_64"].update(result=64),
    )
    for mutate in changes:
        changed = deepcopy(report)
        mutate(changed)
        _reject_execution(lambda bad=changed: verify(bad), "translation validation")
    if allocated:
        _allocation_proofs(report, verify)
    else:
        _reject_execution(lambda: verify(report | {"resources": {}}), "translation validation")
    frames["copy_service"]["Take"]["callees"]["SlotIndex"] = 2
    _reject_execution(lambda: verify(report), "static calls")


def _incremental_proofs(report: dict[str, Any], verify: Callable[[dict[str, Any]], object]) -> None:
    changes: tuple[Callable[[dict[str, Any]], object], ...] = (
        lambda r: r["pipeline_sha256"].pop("packet_caller_words.v"),
        lambda r: r["pipeline_theorems"].remove("StageReuse.exact_rebuild"),
        lambda r: r["pipeline_theorems"].remove("StageReturn.inverse"),
        lambda r: r["pipeline_theorems"].remove("packet_effects.windows_9"),
        lambda r: r["pipeline_theorems"].remove("slots_effects.words_checked"),
        lambda r: r["slot_index"][1]["index_65"].update(result=1),
        lambda r: r.update(providers_sha256="0" * 64),
        lambda r: r["reuse_after_mask_change"].update(HasLiveRequestId=True),
        lambda r: r["reuse_after_mask_change"].update(RingOccupancy=False),
    )
    for mutate in changes:
        altered = deepcopy(report)
        mutate(altered)
        _reject_execution(lambda bad=altered: verify(bad), "translation validation")
    for name in ("copy_service", "first_slice"):
        saves = report["resources"][name]["caller_saves"]
        with patch.dict(saves, transfers_sha256="0" * 64):
            _reject_execution(lambda: verify(report), "reservation")
        prefixes = saves["prefix_lengths"]
        with patch.dict(prefixes, {next(iter(prefixes)): [0, 0]}):
            _reject_execution(lambda: verify(report), "reservation")


def _route_proofs(report: dict[str, Any], verify: Callable[[dict[str, Any]], object]) -> None:
    changes: tuple[Callable[[dict[str, Any]], object], ...] = (
        lambda r: r["pipeline_sha256"].pop("native_stage0_activation.v"),
        lambda r: r["pipeline_theorems"].remove("StageProviders.same_copies"),
        lambda r: r["pipeline_theorems"].remove("StageRoute.denied_after_return"),
        lambda r: r["pipeline_theorems"].remove("packet_effects.executed_3"),
        lambda r: r["pipeline_theorems"].remove("slots_effects.routes_0"),
        lambda r: r["package_reuse"].update(argument=64),
        lambda r: r["package_reuse"]["copied_providers"][1]["path"].remove("Bridge.Slot"),
        lambda r: r["package_reuse"]["copied_providers"][0].update(id=5),
        lambda r: r["package_reuse"]["policies"][0].update(reuse=True),
        lambda r: r["package_reuse"]["policies"][1].update(reuse=1),
        lambda r: r["package_reuse"]["policies"][0].update(old_caller_with_changed_provider=0),
        lambda r: r["package_reuse"]["policies"][1].update(original_calls_remaining=0),
        lambda r: r["package_reuse"]["policies"][1].update(rebuilt_result=1),
    )
    for mutate in changes:
        altered = deepcopy(report)
        mutate(altered)
        _reject_execution(lambda bad=altered: verify(bad), "translation validation")
    for name, fn in (("copy_service", "Take"), ("first_slice", "PrepareAndValidatePacket")):
        client = report["resources"][name]
        callee = client["callee_transfers"]
        row = client["registers"][fn]
        for target, field in (
            (callee, "table_sha256"), (client, "call_registers_sha256"),
            (callee["overflow_counts"], fn), (row, "call_word_bound"),
            (row["before_optimization"], "call_word_bound"), (row["before_optimization"], "peak_private_bytes"),
        ):
            with patch.dict(target, {field: "0" * 64 if field.endswith("sha256") else [0, 1]}):
                _reject_execution(lambda: verify(report), "reservation")


def _linked_proofs(report: dict[str, Any], verify: Callable[[dict[str, Any]], object]) -> None:
    for law in ("StageLink.invoke", "StageEnvelope.coverage", "slots_effects.writer", "packet_effects.represented_9"):
        changed = deepcopy(report)
        changed["pipeline_theorems"].remove(law)
        _reject_execution(lambda bad=changed: verify(bad), "translation validation")
    for unit in ("link_words", "low_call", "word_image", "representation"):
        changed = deepcopy(report)
        changed["pipeline_sha256"].pop(f"native_stage0_{unit}.v")
        _reject_execution(lambda bad=changed: verify(bad), "translation validation")
    for name, fn in (("copy_service", "Submit"), ("copy_service", "Take"), ("first_slice", "PrepareAndValidatePacket")):
        client = report["resources"][name]
        row = client["registers"][fn]
        linked = row["linked_calls"]
        for target, field in ((row, "call_count_bound"), (linked, "depth_bound")):
            with patch.dict(target, {field: target[field] - 1}):
                _reject_execution(lambda: verify(report), "reservation")
        for field in ("private_byte_bound", "word_bound"):
            for index in (0, 1):
                pair = linked[field].copy()
                pair[index] -= 1
                with patch.dict(linked, {field: pair}):
                    _reject_execution(lambda: verify(report), "reservation")


def _caller_saves() -> None:
    reader = holdfast_native_resources
    words = reader._transfers()
    registers = {"Scan": {"register_span": [81, 16]}, "Leaf": {"register_span": [7, 7]}}
    prefixes = {"Scan": [24, 16], "Leaf": [7, 7]}
    record = {"transfers": words, "prefix_lengths": prefixes}

    def check() -> dict[str, Any]:
        return reader._caller_saves(record, registers)

    ensure(check() == {"transfers_sha256": "afbbac3cfb677e6e177c516b2aaf4c4b25de4a16299ef7fe5bda9da0fb7a4e07",
                       "prefix_lengths": prefixes}, "save table differs from the checked window")
    for field in ("sd", "sc", "ld", "lc", "clear", "offset", "register"):
        with patch.dict(words[-1], {field: words[0][field]}):
            _reject_execution(check, "caller-save")
    for pair in ([25, 16], [24, 15], [24, 16.0], [16, 24]):
        with patch.dict(prefixes, Scan=pair):
            _reject_execution(check, "register prefix")
    with patch.dict(record, transfers=words[:-1]):
        _reject_execution(check, "caller-save")


def _allocation_proofs(report: dict[str, Any], verify: Callable[[dict[str, Any]], object]) -> None:
    service = report["resources"]["copy_service"]["registers"]
    ensure(service["Take"]["register_span"] == [43, 43] and service["Take"]["peak_private_bytes"] == [1872, 1552],
           "a nested copy reduces the caller's reservation without changing its span")
    changes: tuple[tuple[str, Callable[[dict[str, Any]], object]], ...] = (
        ("translation validation", lambda r: r["pipeline_sha256"].pop("native_stage0_bank.v")),
        ("translation validation", lambda r: r["pipeline_theorems"].remove("StageFault.no_publication")),
        ("translation validation", lambda r: r["pipeline_theorems"].remove("slots_effects.machine_0")),
        ("translation validation", lambda r: r["clients"]["first_slice"].update(effect_proof_sha256="0" * 64)),
        ("client inventory", lambda r: r.pop("resources")),
        ("certified inputs", lambda r: r["resources"]["first_slice"].update(layout_sha256="0" * 64)),
        ("certified inputs", lambda r: r["resources"]["copy_service"]["registers"]["Submit"].update(
            register_span=[82, 45])),
        ("certified inputs", lambda r: r["resources"]["copy_service"]["ir_budgets"]["0"]["Submit"].update(
            statement_visit_bound=[28624, 27887])),
        ("reservation", lambda r: r["resources"]["first_slice"]["registers"]["PrepareAndValidatePacket"].update(
            peak_private_bytes=[320, 304])),
        ("reservation", lambda r: r["resources"]["copy_service"]["registers"]["Take"].update(
            peak_private_bytes=[1872, 1872])),
        ("reservation", lambda r: r["resources"]["copy_service"]["registers"]["CopyStagedPrefix"].update(
            peak_private_bytes=[1008, 80])),
        ("spill", lambda r: r["resources"]["copy_service"]["ir_budgets"]["0"]["ViewValid"].update(
            peak_spill_bytes=[48, 48])),
        ("spill", lambda r: r["resources"]["first_slice"]["ir_budgets"]["9"]["PrepareAndValidatePacket"].update(
            peak_spill_bytes=[160, 144])),
        ("statement count", lambda r: r["resources"]["first_slice"]["ir_budgets"]["3"]["PrepareSliceHeader"].update(
            statement_visit_bound=[50, 50])),
        ("statement count", lambda r: r["resources"]["copy_service"]["ir_budgets"]["0"]["CopyStagedPrefix"].update(
            statement_visit_bound=[24582, 24576])),
        ("statement count", lambda r: r["resources"]["first_slice"]["ir_budgets"]["9"]["ComputePacketChecksum"].update(
            statement_visit_bound=[36, 34.0])),
        ("resource inventory", lambda r: r["resources"]["first_slice"]["registers"].pop("WritePacket8")),
    )
    for reason, mutate in changes:
        altered = deepcopy(report)
        mutate(altered)
        _reject_execution(lambda bad=altered: verify(bad), reason)


def _spill_layout() -> None:
    kinds = ("int", "cap", "int", "cap", "int")
    slots = [{"slot": i, "slot_kind": kind} for i, kind in enumerate(kinds)]
    functions = {"Mixed": {"frame": {"spill_slots": slots}}}
    positions = [{"kind": kind, "byte_offset": offset}
                 for kind, offset in zip(kinds, (32, 0, 40, 16, 48), strict=True)]
    layouts = {"Mixed": {"slots": positions, "local_spill_bytes": 64}}
    pipeline = {"ir_budgets": {}, "registers": {}, "spill_layouts": layouts}

    def observe() -> dict[str, Any]:
        return holdfast_native_resources.observe({"test": {"pipeline": pipeline}}, {"test": functions})

    ensure(observe()["test"]["layout_sha256"] == _sha(holdfast_native_ir._canonical(layouts)),
           "mixed layout differs from the independent declaration order")
    for slot, offset in ((0, 8), (1, False), (2, 32), (3, 24), (4, 56)):
        with patch.dict(positions[slot], byte_offset=offset):
            _reject_execution(observe, "spill layout")
    with patch.dict(layouts["Mixed"], local_spill_bytes=56):
        _reject_execution(observe, "spill layout")
    for change in ({"slot": 1}, {"slot": False}, {"slot_kind": "unknown"}):
        with patch.dict(slots[0], change):
            _reject_execution(observe, "spill declaration")


def _register_spans() -> None:
    reader = holdfast_native_registers
    packet = (
        b"Definition emitted_Example : IRStmt := IRFrame [SlotCap] "
        b"(IRSeq (IRCall 999 [3%nat; 80%nat] 2) (IRSeq (IRSpillCap 222 3) "
        b"(IRLoop 4096 (EConst 1) (IRWrite 3 (EConst 999) (EVar 4))))).\n"
    )

    def verify(raw: bytes, pair: list[int]) -> None:
        terms = reader.frames(reader.definitions(raw), "first_slice", ("Example",))
        reader.verify(terms, {"Example": {"register_span": pair}})

    verify(packet, [81, 45])
    for src, dst, spans in (
        (b"80%nat", b"81%nat", [82, 46]), (b"80%nat", b"44%nat", [45, 81]),
        (b"] 2)", b"] 45)", [81, 82]), (b"222 3", b"222 85", [86, 86]),
        (b"EVar 4", b"ECapLen 45", [81, 82]), (b"IRWrite 3", b"IRWrite 93", [94, 94]),
    ):
        changed = packet.replace(src, dst)
        verify(changed, spans)
        _reject_execution(lambda raw=changed: verify(raw, [81, 45]), "register span")
    _reject_execution(lambda: verify(packet + packet, [81, 45]), "repeated projected definition")
    _reject_execution(lambda: verify(b"", [81, 45]), "missing projected register frame")
    _reject_execution(lambda: verify(packet.replace(b"80%nat", b"80"), [81, 45]), "call arguments")
    _reject_execution(lambda: verify(packet.replace(b"IRWrite", b"IRUnknown"), [81, 45]), "unknown projected term")
    _reject_execution(lambda: verify(packet.replace(b").", b"."), [81, 45]), "incomplete projected term")

    service = (
        b"Definition emitted_WriteU32 : IRStmt := IRFrame [SlotInt] (IRValAssign 95 (EConst 0)).\n"
        b"Definition service_WriteU32 := IRFrame [SlotInt] (IRCall 4 [25%nat] 30).\n"
        b"Definition scan_test := EBin BLt (EVar 7) (EVar 5).\n"
        b"Definition scan_step := IRRead 25 3 (EConst 12).\n"
        b"Definition service_HasLiveRequestId := IRFrame [SlotCap] (IRLoop 64 scan_test scan_step).\n"
        b"Definition copy_prefix (dst : nat) off (src : nat) start n :=\n"
        b"  IRSeq (IRRead 81 src start) (IRWrite dst off (EVar 81)).\n"
        b"Definition service_Submit := IRFrame [SlotCap] (copy_prefix 3 (EVar 5) 4 (EConst 0) (EVar 10)).\n"
    )
    table = {"WriteU32": {"register_span": [31, 31]}, "HasLiveRequestId": {"register_span": [26, 26]},
             "Submit": {"register_span": [82, 46]}}
    terms = reader.frames(reader.definitions(service), "copy_service", tuple(table))
    reader.verify(terms, table)
    _reject_execution(lambda: reader.verify(terms, {}), "function inventory")
    for helper in ("scan_step", "scan_test", "copy_prefix"):
        with patch.dict(terms):
            del terms[helper]
            _reject_execution(lambda: reader.verify(terms, table), "register helper")


def _optimizer_index() -> None:
    source = bytearray()

    def site(text: str) -> dict[str, Any]:
        start = len(source)
        source.extend(text.encode())
        return {"span": [start, len(source)], "site_id": f"example@{start}:{len(source)}#op"}

    raw = {"op": "var", "name": "raw"}
    mask = {"op": "scalar_binary", "operator": "&", **site("index & 63u32"),
            "left": {"op": "var", "name": "index"}, "right": {"op": "const_nat", "literal": "63", "span": [8, 13]}}
    condition = {"op": "scalar_binary", "operator": "<", **site("raw < CAPACITY"), "left": raw, "right": _literal(64)}
    statements = [
        {"op": "val_assign", "dst": "raw", "expr": mask},
        {"op": "branch", "cond": condition, "then": {"op": "ret", "loans_restored": True, "value": raw},
         "else": {"op": "nop"}},
        {"op": "ret", "loans_restored": True, "value": _literal(0)},
    ]
    functions: list[dict[str, Any]] = [
        {"name": "SlotIndex", "parameters": [{"name": "index", "mode": "byval"}], "result_type": "u32",
         "frame": {"body": {"op": "seq", "stmts": statements}}},
    ]
    for caller, operand in holdfast_native_opt._ARGUMENTS.items():
        base, dot, field = operand.partition(".")
        arg: dict[str, Any] = {"op": "var", "name": base}
        if dot:
            arg = {"op": "read_field", "target": arg, "field": field}
        call = {"op": "call_static", "callee": "SlotIndex", "args": [arg], **site(f"SlotIndex({operand})")}
        functions.append({"name": caller, "frame": call})
    program = {"module": "Examples.CopyService", "functions": functions}
    test = holdfast_native_opt._index
    wide, expanded = holdfast_native_opt._widen(program, bytes(source))
    original = test(program, bytes(source), 63, incremental=True)
    control = test(wide, expanded, 127, incremental=True)
    ensure(original["decision"] == "eliminated" and control["decision"] == "retained", "guard elimination")
    ensure(control["calls"][-1]["span"][0] == original["calls"][-1]["span"][0] + 1, "stale call span")
    comparison = holdfast_native_opt._package_reuse(original, control)
    holdfast_native_opt._check_package(comparison, original, control)
    stale, opaque = comparison["policies"]
    ensure(stale["old_caller_with_changed_provider"] == 1 and opaque["old_caller_with_changed_provider"] == 0,
           "a copied call must keep the old mask after relinking")
    with patch.dict(stale, reuse=True):
        _reject_execution(lambda: holdfast_native_opt._check_package(comparison, original, control), "package reuse")
    for field in ("signature_sha256", "dispatch_id", "declaration"):
        with patch.dict(control["provider"], {field: "other"}):
            _reject_execution(lambda: holdfast_native_opt._check_package(comparison, original, control), "package provider")
    with patch.dict(control["provider"], frame_sha256=original["provider"]["frame_sha256"]):
        _reject_execution(lambda: holdfast_native_opt._check_package(comparison, original, control), "provider frame")
    wide["functions"][0]["frame"]["body"]["stmts"][1]["cond"]["operator"] = "<="
    _reject_execution(lambda: test(wide, expanded, 127), "SlotIndex(64)")
    functions[-1]["frame"]["args"][0]["field"] = "Produced"
    _reject_execution(lambda: test(program, bytes(source), 63), "SlotIndex operand")


def _frame_export() -> None:
    producer = holdfast_native_replay.replay
    current = holdfast_handoff_census.SENTRY_REVISION
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        raw = b"annotated and erased"
        response = {"accepted": True, "frames": {"proof_sha256": _sha(raw)}}
        output: bytes | None = raw

        def run(_source: Path, args: list[str], *, env: object) -> subprocess.CompletedProcess[str]:
            if "--frames-output" in args and output is not None:
                Path(args[-1]).write_bytes(output)
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(response), stderr="")

        def qualify(kind: str, client: str, revision: str = current) -> None:
            holdfast_native_replay._qualify_client(work, work / "source", {}, revision, kind, client)

        with patch.object(producer, "_run_holdfast_cli", side_effect=run) as invoke:
            qualify("packet", "first_slice")
            qualify("payload", "copy_service")
            qualify("service", "copy_service")
            ensure([call.args[1][2:] for call in invoke.call_args_list] == [
                ["--packet", "--frames-output", str(work / "first_slice-frames.v")], ["--payload"],
                ["--service", "--frames-output", str(work / "copy_service-frames.v")],
            ], "each checked frame input must be exported once")
            _reject_execution(lambda: qualify("packet", "first_slice"), "pre-existing")
            qualify("packet", "first_slice", holdfast_handoff_census.PACKET_EXECUTION_REVISION)
            ensure(invoke.call_args.args[1][2:] == ["--packet"], "legacy command changed")
            output = None
            _reject_execution(lambda: qualify("packet", "missing"), "mismatched")
            output = b"erased only"
            _reject_execution(lambda: qualify("service", "substituted"), "mismatched")


def _erasure_inputs() -> None:
    source = b"public Unit Step()\n{\n    invariant a\n    decreases b\n}\n"
    markers = []
    sites = []
    for index, kind in enumerate(("invariant", "decreases"), start=1):
        start = source.index(kind.encode())
        stop = source.index(b"\n", start)
        sites.append({"kind": kind, "declaration": "Step", "span": [start, stop]})
        markers.append({"op": "proof_ghost", "rule_family": "sequence", "ghost_kind": kind, "span": [start, stop],
                        "site_id": f"Client.Step@{start}:{stop}#ghost_{kind}:g{index}"})
    body = {"op": "seq", "stmts": markers}
    fn = {"name": "Step", "span": [0, len(source)], "frame": {"body": body}}
    before = {"functions": [fn]}
    doc = {"module": "Client", "pre_erasure_ir": before, "erased_proof_sites": sites}
    names = holdfast_native_ir._erasure_sites(doc, source)
    ensure(names.count(b"Object [") == 2 and b"#ghost_decreases:g2" in names, "missing ordered erasure sites")
    ensure(holdfast_native_ir._erase(body) == {"op": "seq", "stmts": []}, "statement erasure")
    _reject_execution(lambda: holdfast_native_ir._erase({"args": markers}), "outside instruction list")
    _reject_execution(lambda: holdfast_native_ir._erasure_sites(doc, source.replace(b"decreases", b"invariant")),
                      "authored proof markers")
    _reject_execution(lambda: holdfast_native_ir._erasure_sites(doc | {"erased_proof_sites": sites[::-1]}, source),
                      "ordered erasure sites")
    annotated = holdfast_native_ir._canonical(before)
    chunks = [b'"' + annotated[i:i + 256].replace(b'"', b'""') + b'"' for i in range(0, len(annotated), 256)]
    unit = (b'Definition annotated_json := String.concat "" [\n' + b";\n".join(chunks)
            + b"].\nImport StageJSON.\nTheorem client_erasure :\n  StageErasure.matches annotated_json client_json ["
            + names + b"].\n")

    def check(raw: bytes) -> None:
        holdfast_native_ir._guarded_frame_input(raw, "first_slice", doc, source)

    with patch.object(holdfast_native_ir, "_ANNOTATED_CLIENTS", {"first_slice": _sha(annotated)}):
        check(unit)
        for mutant in (b"", unit + unit, unit.replace(names, b""), unit.replace(b"g2", b"g1", 1),
                       unit.replace(b"annotated_json client_json", b"client_json client_json")):
            _reject_execution(lambda bad=mutant: check(bad), "embed different")
        markers.reverse()
        _reject_execution(lambda: check(unit), "annotated module")
        _reject_execution(lambda: holdfast_native_ir._erasure_sites(doc, source), "authored proof markers")


def _trace_proofs() -> None:
    # The independent client bytes and frame bounds predate the new proof reports.
    evidence = ROOT / holdfast_pin.EVIDENCE_REL
    old = _read(evidence / "holdfast-native-ir-36bfa91-20261227/native-observations.json")
    checked = _read(evidence / "holdfast-native-execution-36bfa91-20261227/verification.json")
    development = checked["development_execution"]
    revision = holdfast_handoff_census.PACKET_EXECUTION_REVISION
    sources = holdfast_handoff_census.PACKET_EXECUTION_SOURCES
    reports = deepcopy(old["client_proofs"])

    def check(proofs: object) -> dict[str, object]:
        return holdfast_native_ir._client_proofs(proofs, sources, checked["clients"], revision, comparison=development)

    _reject_execution(lambda: check(old["client_proofs"]), "native packet proof")
    packet = reports["packet"]
    packet["functions"] = ["WritePacket8", "PrepareSliceHeader", *packet["functions"]]
    packet["projection_sha256"] = holdfast_native_ir._PACKET_PROJECTION
    packet["helper_probes"] = {"cases": 4, "theorems": ["PacketHelpers.eight_writes", "PacketHelpers.clear_and_narrow"]}
    packet["ordered_accesses"] = {
        "cases": 9, "packet_memory_sha256": "856449c9b35b0f711543b0f1f274133f8e2ee303a99dca6f7a4c080da11ab92d",
        "proof_sha256": holdfast_native_ir._PACKET_ACCESSES,
        "theorems": ["StageTrace.forget_events", "StageTrace.trace_memory", "packet_accesses"],
    }
    service = reports["service"]
    service["theorems"].extend(holdfast_native_service.HISTORY)
    service["trace_theorems"] = packet["ordered_accesses"]["theorems"][:2]
    service["ordered_accesses"] = holdfast_native_ir._service_accesses(development["copy_trial"], sources)
    for proof, client, names in ((packet, "first_slice", packet["functions"]),
                                 (service, "copy_service", list(holdfast_native_service.FRAME_FUNCTIONS))):
        proof["frames"] = {
            "projected_functions": names, "proof_sha256": holdfast_native_ir._FRAME_INPUTS[client],
            "static_frame_bounds": deepcopy(development["static_frame_bounds"][client]),
            "theorems": list(holdfast_native_ir._FRAME_THEOREMS),
        }
    ensure(check(reports)["service_theorems"] == 27, "missing service history")
    ensure(holdfast_native_ir._proof_bounds(reports) == development["static_frame_bounds"], "frame binding")
    for kind, change in (
        ("packet", lambda r: r["helper_probes"].update(cases=3)),
        ("packet", lambda r: r["frames"]["projected_functions"].pop()),
        ("packet", lambda r: r["frames"]["theorems"].remove("StageAuthority.checked_execution")),
        ("packet", lambda r: r["ordered_accesses"].update(packet_memory_sha256="a" * 64)),
        ("service", lambda r: r["theorems"].remove("wrapped_history")),
        ("service", lambda r: r["frames"]["static_frame_bounds"]["Submit"].update(slots=50)),
        ("service", lambda r: r["frames"].update(proof_sha256=packet["frames"]["proof_sha256"])),
        ("service", lambda r: r["ordered_accesses"].update(extracted_ml_sha256="b" * 64)),
        ("service", lambda r: r["ordered_accesses"]["frozen"].update(calls=1199)),
        ("service", lambda r: r["ordered_accesses"]["controls"].update(arena_accesses_sha256="c" * 64)),
    ):
        altered = deepcopy(reports)
        change(altered[kind])
        _reject_execution(lambda bad=altered: check(bad), f"native {kind} proof")

    revision = holdfast_handoff_census.SENTRY_REVISION
    sources = holdfast_handoff_census.SENTRY_SOURCES
    _reject_execution(lambda: check(reports), "native packet proof")
    packet["ordered_accesses"]["proof_sha256"] = holdfast_native_ir._GUARDED_PACKET_ACCESSES
    service["ordered_accesses"] = holdfast_native_ir._service_accesses(development["copy_trial"], sources, guarded=True)
    for proof, client in ((packet, "first_slice"), (service, "copy_service")):
        proof["frames"].update(annotated_sha256=holdfast_native_ir._ANNOTATED_CLIENTS[client],
                               proof_sha256=holdfast_native_ir._GUARDED_FRAME_INPUTS[client],
                               theorems=list(holdfast_native_ir._GUARDED_FRAME_THEOREMS))
    summary = check(reports)
    ensure(summary["packet_frame_theorems"] == summary["service_frame_theorems"] == 29,
           "guard, entry, depth or erasure proofs missing")
    for kind, change in (
        ("packet", lambda r: r["frames"].update(annotated_sha256=r["erased_ir_sha256"])),
        ("service", lambda r: r["frames"].pop("annotated_sha256")),
        ("packet", lambda r: r["frames"]["theorems"].remove("StageEntry.initialized_roots")),
        ("service", lambda r: r["frames"]["theorems"].remove("StageDepth.refusal")),
        ("packet", lambda r: r["frames"]["theorems"].remove("StageGuard.exact_run")),
        ("service", lambda r: r["frames"]["theorems"].remove("StageErasure.execution")),
        ("packet", lambda r: r["frames"]["theorems"].remove("client_erasure")),
        ("service", lambda r: r["frames"].update(proof_sha256=holdfast_native_ir._FRAME_INPUTS["copy_service"])),
        ("packet", lambda r: r["ordered_accesses"].update(proof_sha256=holdfast_native_ir._PACKET_ACCESSES)),
        ("service", lambda r: r.update(ordered_accesses=holdfast_native_ir._service_accesses(development["copy_trial"], sources))),
    ):
        altered = deepcopy(reports)
        change(altered[kind])
        _reject_execution(lambda bad=altered: check(bad), f"native {kind} proof")


def _service_dispatch() -> None:
    baseline = ROOT / holdfast_pin.EVIDENCE_REL / "holdfast-native-ir-36bfa91-20261227"
    observations = holdfast_native_ir._json(read_record(baseline / "native-observations.json"), "native fixture")
    frames = observations["call_frames"]["copy_service"]
    holdfast_native_service.verify_frames(frames)
    names = holdfast_native_service.FUNCTIONS
    slots = b"slot prefix\n"
    lines = [slots.decode(), "Definition emitted_ViewValid := IRCall 3 [0%nat; 1%nat] 5."]
    table = ["Definition service_calls : FuncEnv := fun id => match id with"]
    for index, name in enumerate(names):
        prefix, result = ("emitted", 6) if index < 9 else ("service", 22)
        calls = [f"IRCall {names.index(target)} []" for target, count in frames[name]["callees"].items()
                 for _ in range(count)]
        if name == "HasLiveRequestId":
            lines.append(f"Definition scan_step := {calls.pop()}.")
        lines.append(f"Definition {prefix}_{name} := {' '.join(calls)}.")
        table.append(f"| {index} => ([], {prefix}_{name}, {result})")
    raw = "\n".join([*lines, *table, "| _ => ([], IRUnknownOp id, 0)", "end.", ""]).encode()
    check = holdfast_native_service.verify_projection
    check(raw, slots)
    reuse = {name: name not in {"SlotIndex", "HasLiveRequestId", "Submit", "Take", "CanSubmit", "CanTake"}
             for name in frames}
    check(raw, slots, reuse=reuse)
    for name, decision in reuse.items():
        for replacement in (not decision, int(decision)):
            changed = reuse | {name: replacement}
            _reject_execution(lambda bad=changed: check(raw, slots, reuse=bad), "service reuse")
    _reject_execution(lambda: check(raw.replace(b"IRCall 3 ", b"IRCall 5 ", 1), slots, reuse=reuse), "ViewValid")
    _reject_execution(lambda: check(raw, slots, reuse={}), "service reuse")
    _reject_execution(lambda: check(raw, b"other"), "slot projection")
    for before, after, pattern in (
        (b"service_Submit, 22", b"service_Take, 22", "dispatch mismatch"),
        (b"service_Take, 22", b"service_Take, 6", "dispatch mismatch"),
        (b"IRUnknownOp", b"IRNop", "fallback"), (b"scan_step", b"scan_omit", "definition"),
        (b"IRCall 4 ", b"IRCall 5 ", "service static calls"), (b"IRCall 4 ", b"IRCall 99 ", "dispatch index"),
    ):
        altered = raw.replace(before, after, 1)
        _reject_execution(lambda changed=altered: check(changed, slots), pattern)
    frames["Submit"]["callees"]["WriteU32"] -= 1
    _reject_execution(lambda: holdfast_native_service.verify_frames(frames), "service static calls")
    frames["Submit"]["callees"]["ViewValid"] = 1
    _reject_execution(lambda: holdfast_native_service.verify_frames(frames), "reachable functions")


def _raw_replay_identity() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _fixture(root)
        _reject_execution(lambda: holdfast_native_replay.recheck(root, root), "no native IR receipt")
        for name in ("first_slice", "copy_service"):
            _write(root / f"{name}-ir.json", {})
        _reject_execution(lambda: holdfast_native_ir.verify_active(root, manifest, _NATIVE_SHA, ir_dir=root),
                          "native IR input digest")


def _schema2_refusals(root: Path, native: Path) -> None:
    """Rebind both documents to the same incorrect pair of exports."""
    manifest = native / "manifest.json"
    original = _read(native / "native-observations.json")
    bindings = _read(native / "input-bindings.json")
    for field, value, message in (
        ("arms", 15, "source and arm inventory"),
        ("uses", 30, "source and arm inventory"),
        ("schema1_sha256", "0" * 64, "source and arm inventory"),
        ("client_ir_sha256", "0" * 64, "schema 2 client digests"),
        ("total_int_slots", 0, "copy_service report summary"),
    ):
        changed = deepcopy(original)
        if field == "client_ir_sha256":
            changed[field]["copy_service"] = value
        elif field == "total_int_slots":
            changed["clients"]["copy_service"]["purecap_frame_check"][field] = value
        else:
            changed["schema2"]["copy_service"][field] = value
        raw = json.dumps(changed).encode()
        _retarget_member(manifest, "native-observations.json", raw)
        joined = bindings | {"observations_sha256": _sha(raw), "client_ir_sha256": changed["client_ir_sha256"]}
        sha = _retarget_member(manifest, "input-bindings.json", json.dumps(joined).encode())
        _refuse(root, manifest, sha, message)


def _retained_execution(suffix: str, digest: str, *, boundaries: bool) -> None:
    native = f"holdfast-native-ir-{suffix}"
    run = f"holdfast-native-execution-{suffix}"
    packet = f"holdfast-q25ba-{suffix}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evidence = root / holdfast_pin.EVIDENCE_REL
        source = ROOT / holdfast_pin.EVIDENCE_REL
        for directory in (native, run):
            copy_records(source / directory, evidence / directory)
        (evidence / packet).mkdir()
        bindings = _read(evidence / native / "input-bindings.json")
        members = ["manifest.json", "verifiedos-handoff.json.gz", "handoff-verify.json", "qualification.json.gz"]
        if holdfast_handoff_census.requires_packet_decision(bindings["holdfast_revision"]):
            members.append("pilot-review.json")
        for name in members:
            (evidence / packet / name).write_bytes(read_record(source / packet / name))
        for rel in bindings["reviewed_verifiedos_inputs_sha256"]:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, root / rel)
        revision = bindings["holdfast_revision"]
        (root / "tools").mkdir()
        _write(root / holdfast_pin.PIN_FILE, {
            "schema": holdfast_pin.SCHEMA, "revision": revision,
            "replays": {"q25ba": {"path": f"{packet}/manifest.json", "sha256": bindings["q25ba_manifest_sha256"]}},
        })
        manifest = evidence / run / "manifest.json"
        live = _read(manifest.parent / "verification.json")
        native_digest = live["native_manifest_sha256"]
        offline = holdfast_native_ir.verify_active(root, evidence / native / "manifest.json", native_digest)
        route = {"revision": revision, "native_ir": {"path": f"{native}/manifest.json", "sha256": native_digest},
                 "native_execution": {"path": f"{run}/manifest.json", "sha256": digest}}

        def verify(sha: str) -> dict[str, object]:
            return holdfast_native_ir.verify_retained_execution(root, manifest, sha, verification=offline)

        with patch.object(holdfast_pin, "route_replays", return_value=route):
            result = verify(digest)
            ensure(result["retained_execution_checked"] is True and result["raw_ir_rechecked"] is False,
                   "offline evidence must not claim raw replay")
            fresh = deepcopy(live)
            with patch.object(holdfast_native_ir, "verify_active", return_value=fresh):
                replay: Any = holdfast_native_replay.recheck(root, root)
                ensure(replay["native_execution"]["raw_ir_rechecked"] is True, "fresh replay must compare all bytes")
                fresh["development_execution"]["copy_cases"]["InitGeneration"] = 2
                _reject_execution(lambda: holdfast_native_replay.recheck(root, root), "bytes differ")

            _reject_execution(lambda: verify("0" * 64), "manifest SHA-256")
            if "packet_memory" in live["development_execution"]:
                memory = live["development_execution"]["packet_memory"]
                ensure(result["packet_memory_sha256"] == _sha(holdfast_native_ir._canonical(memory)),
                       "retained packet byte operations are unbound")
                for mutation in ("omit", "duplicate", "reorder", "value", "missing_case", "framing", "boolean"):
                    altered = deepcopy(live)
                    events = altered["development_execution"]["packet_memory"]
                    full = events["full"]
                    if mutation == "omit":
                        del full[0]
                    elif mutation == "duplicate":
                        full.append(full[-1])
                    elif mutation == "reorder":
                        full[0], full[1] = full[1], full[0]
                    elif mutation == "value":
                        full[0][2] = 1
                    elif mutation == "missing_case":
                        del events["overlap"]
                    elif mutation == "framing":
                        events["short"].append(full[0])
                    else:
                        full[0][2] = False
                    sha = _retarget_member(manifest, "verification.json", json.dumps(altered).encode())
                    _reject_execution(lambda s=sha: verify(s), "coverage")
            if "span_authority_sites" in live["development_execution"]:
                sites = live["development_execution"]["span_authority_sites"]
                ensure(result["span_authority_sites"] == sites, "retained authority coverage missing")
                for key in ("capability", "derived_spans", "branch", "write"):
                    mutated = deepcopy(live)
                    mutated["development_execution"]["span_authority_sites"]["copy_service"][key] -= 1
                    sha = _retarget_member(manifest, "verification.json", json.dumps(mutated).encode())
                    _reject_execution(lambda s=sha: verify(s), "coverage")
                mutated = deepcopy(live)
                del mutated["development_execution"]["span_authority_sites"]
                sha = _retarget_member(manifest, "verification.json", json.dumps(mutated).encode())
                _reject_execution(lambda: verify(sha), "coverage")
            if boundaries:
                for field in ("copy_entry_authority", "packet_boundary_cases"):
                    mutated = deepcopy(live)
                    del mutated["development_execution"][field]
                    sha = _retarget_member(manifest, "verification.json", json.dumps(mutated).encode())
                    _reject_execution(lambda s=sha: verify(s), "coverage")
                mutated = deepcopy(live)
                mutated["development_execution"]["copy_entry_authority"]["Take"][-1] = "accepted"
                sha = _retarget_member(manifest, "verification.json", json.dumps(mutated).encode())
                _reject_execution(lambda: verify(sha), "coverage")
            if holdfast_handoff_census.requires_packet_instance(revision):
                ensure(result["copy_service"] == live["development_execution"]["copy_service"], "missing service evidence")
                for name, field in (("live_id", "trace_sha256"), ("round_trip", "cases_sha256"),
                                    ("round_trip", "arena_accesses_sha256")):
                    altered = deepcopy(live)
                    altered["development_execution"]["copy_service"][name][field] = "0" * 64
                    sha = _retarget_member(manifest, "verification.json", json.dumps(altered).encode())
                    _reject_execution(lambda s=sha: verify(s), "coverage")
            if "copy_trial" in live["development_execution"]:
                ensure(result["copy_trial"] == live["development_execution"]["copy_trial"], "copy campaign not checked")
                for key in ("copy_trial", "copy_transitions"):
                    altered = deepcopy(live)
                    del altered["development_execution"][key]
                    sha = _retarget_member(manifest, "verification.json", json.dumps(altered).encode())
                    _reject_execution(lambda s=sha: verify(s), "coverage")
                for name in ("frozen", "controls"):
                    for field in ("counts", "metadata_reads", "arena_accesses_sha256"):
                        altered = deepcopy(live)
                        del altered["development_execution"]["copy_trial"][name][field]
                        sha = _retarget_member(manifest, "verification.json", json.dumps(altered).encode())
                        _reject_execution(lambda s=sha: verify(s), "coverage")
            for reason, mutate in (
                ("identity", lambda r, _d: r.update(production_admission=True)),
                ("identity", lambda r, _d: r.update(native_manifest_sha256="0" * 64)),
                ("identity", lambda r, _d: r.update(raw_ir_rechecked=1)),
                ("coverage", lambda _r, d: d.update(qualification_sha256="0" * 64)),
                ("coverage", lambda _r, d: d["matched_packet_calls"].pop()),
                ("coverage", lambda _r, d: d["detected_packet_controls"].clear()),
                ("coverage", lambda _r, d: d["copy_cases"].update(RingOccupancy=6)),
                ("coverage", lambda _r, d: d["copy_guard_refusals"].update(CanTake=True)),
                ("coverage", lambda _r, d: d["copy_interpretation_gaps"]["unbound_names"].append("STALE")),
                ("coverage", lambda _r, d: d.update(full_interpretation_checked=True)),
                ("function inventory", lambda _r, d: d["static_frame_bounds"]["first_slice"].pop("WritePacket8")),
                ("depth", lambda _r, d: d["static_frame_bounds"]["copy_service"]["Take"].update(frames=1)),
                ("census", lambda _r, d: d["static_frame_bounds"]["copy_service"]["Submit"].update(
                    int_slots=40, slots=52)),
            ):
                changed = deepcopy(live)
                mutate(changed, changed["development_execution"])
                sha = _retarget_member(manifest, "verification.json", json.dumps(changed).encode())
                _reject_execution(lambda s=sha: verify(s), reason)
        if offline.get("client_schema") == 2:
            ensure(offline["qualification_schema"] == 1, "schema 2 must not inherit schema 1 proof coverage")
            _schema2_refusals(root, evidence / native)


def _execution_receipts() -> None:
    _retained_execution("36bfa91-20261227", "60667823abcb06ae2e0c25d51846258e51ffd7ea20043b4dc98f7d076d1caea0",
                        boundaries=True)
    _retained_execution("ad7cbdb-20261212", "3e0af8ccc1f3b31b2fedf8827e329cc8236ac8cb22b0f0fbe503d6a5f573ebd7",
                        boundaries=False)
    _retained_execution("6bd3175-20261213", "935b581e873815bdf6fab08248e4fe64678f4821910c2d7196a31be340a8cfae",
                        boundaries=True)
    _retained_execution("33a470e-20261213", "8900ce0abe9132211688cddac25fea8b6c8300aa4d7bdfb62425a1f336fd3129",
                        boundaries=True)
    _retained_execution("0e19e94-20261214", "2500f031b74ddd29d3b452f996c793f600e653591b319823f56ade15ae9bd95f",
                        boundaries=True)
    _retained_execution("a7980fc-20261214", "7a48923f68288764fd7d73f05230a5605fb1ea66b35324d183685400099a81ae",
                        boundaries=True)


def _literal(value: int) -> execution.Node:
    return {"op": "const_nat", "literal": value}


def _static_span_authority() -> None:
    dst = {"op": "var", "name": "dst"}
    src = {"op": "var", "name": "src"}
    sub = {"op": "var", "name": "sub"}
    narrow = {"op": "cap_narrow", "rule_family": "capability", "cap": dst, "args": [_literal(0), _literal(1)],
              "bounds_checked": True, "widens_bounds": False}
    attenuate = {"op": "cap_attenuate", "rule_family": "capability", "cap": narrow,
                 "keep_read": True, "keep_write": False, "raises_perms": False}
    move = {"op": "cap_move", "rule_family": "capability", "dst": "sub", "slot": 2, "expr": narrow}
    spill = {"op": "cap_spill", "rule_family": "capability", "src": "sub", "slot": 2}
    write = {"op": "mem_fill", "rule_family": "write", "cap": sub}
    borrow = {"op": "cap_borrow", "rule_family": "capability", "expr": sub, "mode": "ref"}
    failure = {"op": "fail_exit", "rule_family": "branch", "loans_restored": True, "pending_loans": []}
    branch = {"op": "branch", "rule_family": "branch", "loans_balanced": True,
              "all_exits_restore_loans": True, "cond": {"op": "const_bool", "literal": False}, "else": failure}
    slots = [{"name": name, "slot_kind": "cap"} for name in ("dst", "src", "sub")]

    def check(*stmts: object, condition: dict[str, Any] = branch, **fields: object) -> dict[str, int]:
        arm = {"op": "seq", "stmts": list(stmts)}
        frame = {"op": "frame", "rule_family": "frame", "loan_disciplined": True, "spill_slots": slots,
                 "body": condition | {"then": arm}, **fields}
        return holdfast_native_ir._span_authority({"Caller": {
            "frame": frame, "parameters": [slots[0] | {"mode": "ref"}, slots[1] | {"mode": "in"}],
        }})

    ensure(check(move, spill, write, borrow) == {
        "frame": 1, "branch": 2, "capability": 4, "derived_spans": 1, "loop": 0, "write": 1,
    }, "untaken branch must contribute to span coverage")
    for expression in (narrow | {"cap": src}, attenuate, narrow | {"cap": attenuate}):
        changed = move | {"expr": expression}
        check(changed, spill, borrow | {"mode": "in"})
        _reject_execution(lambda m=changed: check(m, spill, borrow), "mutable reborrow")
        for op in ("mem_write", "mem_copyprefix", "mem_fill"):
            _reject_execution(lambda m=changed, o=op: check(m, spill, write | {"op": o}), "read-only span")
    for reason, action in (
        ("matching spill", lambda: check(move, spill | {"src": "src"})),
        ("matching spill", lambda: check(move, spill | {"slot": 1})),
        ("matching spill", lambda: check(move)),
        ("unpaired", lambda: check(spill, move)),
        ("outside", lambda: check(write, move, spill)),
        ("outside", lambda: check(move, spill, condition=branch | {"else": write})),
        ("rebound", lambda: check(move, spill, move, spill)),
        ("unchecked span", lambda: check(move | {"expr": narrow | {"widens_bounds": True}}, spill)),
        ("invalid span", lambda: check(move | {"expr": attenuate | {"keep_write": True}}, spill)),
        ("frame loan", lambda: check(move, spill, loan_disciplined=1)),
        ("branch loan", lambda: check(move, spill, condition=branch | {"loans_balanced": 1})),
        ("branch loan", lambda: check(move, spill, condition=branch | {"all_exits_restore_loans": False})),
        ("pending loans", lambda: check(move, spill, failure | {"pending_loans": ["sub"]})),
    ):
        _reject_execution(action, reason)
    for op in ("ret", "fail_exit", "branch_arm"):
        _reject_execution(lambda o=op: check(move, spill, {"op": o, "loans_restored": 1}), "exit loan")
    for op in ("pattern_test", "short_circuit_branch", "branch_match"):
        _reject_execution(lambda o=op: check(move, spill, {"op": o, "loans_balanced": True}), "branch loan")


def _execution_spans() -> None:
    src = {"op": "var", "name": "src"}
    dst = {"op": "var", "name": "dst"}
    narrow = {"op": "cap_narrow", "cap": src, "args": [_literal(1), _literal(3)],
              "bounds_checked": True, "widens_bounds": False}
    copy = {"op": "mem_copyprefix", "cap": dst, "args": [narrow, _literal(2)]}
    routine = {"parameters": [{"mode": "ref", "name": "dst"}, {"mode": "in", "name": "src"}],
               "frame": {"body": {"op": "eval_stmt", "expr": copy}}, "result_type": "Unit"}
    arena = bytearray(b"abcdXYZ")
    machine = execution.Machine({"copy": routine}, arena)
    source, target = execution.Span(0, 4, True), execution.Span(4, 3, True)
    machine.call("copy", target, source)
    ensure(arena == b"abcdbcZ" and machine.reads == {1, 2} and machine.writes == {4, 5},
           "only the copied prefix and selected source bytes are accessed")
    ensure(machine.events == [("R", 1, 98), ("W", 4, 98), ("R", 2, 99), ("W", 5, 99)],
           "the prefix copy must preserve each ordered read and write pair")
    _reject_execution(lambda: machine.call("copy", source, source), "overlapping")
    _reject_execution(lambda: machine.call("copy", target, target), "bounds")
    _reject_execution(lambda: machine.call("copy", execution.Span(6, 2, True), source), "leaves the arena")
    narrow["bounds_checked"] = 1
    _reject_execution(lambda: machine.call("copy", target, source), "unchecked")
    narrow["bounds_checked"] = True
    denied = execution.Machine({"copy": routine}, arena)
    _reject_execution(lambda: denied.call("copy", target, execution.Span(0, 4, True, False)), "unreadable")
    ensure(not denied.reads and not denied.writes, "slicing and shared borrowing must not grant read authority")
    copy.update(cap=narrow, args=[dst, _literal(2)])
    _reject_execution(lambda: machine.call("copy", target, source), "read-only")
    ensure(arena == b"abcdbcZ", "refusals preserve backing bytes")


def _client_history_controls() -> None:
    history = holdfast_native_history
    cases = history.exercise(None)
    ensure([row["accesses"] for row in cases["PrepareAndValidatePacket"]] == [22, 14], "validator history")
    ensure([row["accesses"] for row in cases["CopyStagedPrefix"]] == [4, 0, 0], "pre-copy slice guards")
    destination = execution.Span(1, 1, True)
    events = [("R", 1, 9), ("W", 1, 21), ("R", 1, 21)]
    ensure(history._record(b"\0\t", events, destination, origin=(1 << 36) - 2) == b"\0\x15", "last byte")
    _reject_execution(lambda: history._record(b"\0\t", events, destination, suspended=True), "write authority")
    _reject_execution(lambda: history._record(b"\0\t", events, destination, origin=(1 << 36) - 1), "physical")
    for event, reason in ((("W", 0, 1), "write authority"), (("R", 1, 9), "last store"),
                          (("W", 1, 256), "requires a byte"), (("R", -1, 21), "physical")):
        _reject_execution(lambda altered=[*events, event]: history._record(b"\0\t", altered, destination), reason)

    # Use a synthetic writer so the real interpreter must trap on the eighth
    # store, leaving the exact earlier writes and both guard regions intact.
    writer = next(probe for probe in history._probes() if probe.function == "WritePacket8" and probe.trap)
    after = bytes.fromhex("ffff01020304050607ffffff")
    stores = [{"op": "mem_write", "cap": {"op": "var", "name": "pkt"},
               "index": _literal(i), "value": _literal(i + 1)} for i in range(8)]
    fn: dict[str, Any] = {
        "parameters": [{"name": "pkt", "mode": "ref"}, *({"name": f"b{i}", "mode": "byval"} for i in range(8))],
        "result_type": "Unit", "frame": {"body": {"op": "seq", "stmts": stores}},
    }

    def run() -> None:
        history._run({"WritePacket8": fn}, writer, after)

    run()
    stores[0], stores[1] = stores[1], stores[0]
    _reject_execution(run, "history or caller frame")
    stores.pop()
    _reject_execution(run, "history exit")


def _guarded_histories() -> None:
    dst = {"op": "var", "name": "dst"}
    src = {"op": "var", "name": "src"}
    arg = {"name": "dst", "mode": "ref"}
    writes = [{"op": "mem_write", "cap": dst, "index": _literal(i), "value": _literal(i + 1)} for i in range(8)]
    writer: dict[str, Any] = {
        "parameters": [arg], "result_type": "Unit", "frame": {"body": {"op": "seq", "stmts": writes}},
    }
    outer = {"parameters": [arg, *({"name": f"value{i}", "mode": "byval"} for i in range(8))],
             "result_type": "Unit", "frame": {"body": {"op": "eval_stmt",
                 "expr": {"op": "call_static", "callee": "nested", "args": [dst]}}}}
    count = {"op": "var", "name": "n"}
    narrowed = {"op": "cap_narrow", "cap": src, "args": [{"op": "var", "name": "off"}, count],
                "bounds_checked": True, "widens_bounds": False}
    copier = {"parameters": [arg, {"name": "src", "mode": "in"}, {"name": "off", "mode": "byval"},
                             {"name": "n", "mode": "byval"}], "result_type": "Unit",
              "frame": {"body": {"op": "eval_stmt", "expr": {
                  "op": "mem_copyprefix", "cap": dst, "args": [narrowed, count]}}}}
    programs = {"first_slice": {"WritePacket8": outer, "nested": writer}, "copy_service": {"CopyStagedPrefix": copier}}
    controls = holdfast_native_history.guard_controls
    ensure(controls(programs) == controls(None), "live and offline byte-guard control inventories differ")
    extended = controls(programs, mixed=True)
    ensure(extended == controls(None, mixed=True), "mixed caller loan controls differ offline")
    names = {f"CopyStagedPrefix.{label}" for label in
             ("shared", "exclusive-read", "exclusive-write", "shared-write", "prior-write")}
    ensure(extended.keys() - controls(None).keys() == names, "historical guard inventory or mixed loan cases changed")
    ensure(extended["CopyStagedPrefix.shared"]["events"] == [
        ("R", 7, 27), ("R", 2, 22), ("W", 6, 22), ("R", 2, 22), ("W", 6, 22),
    ], "both shared reads and scratch writes must appear even when the second write is redundant")
    ensure(extended["CopyStagedPrefix.exclusive-read"] == {
        "denied": ("read", 4), "events": [("R", 7, 27), ("R", 3, 23), ("W", 0, 23)],
        "after": bytes((23, 21, 22, 23, 24, 25, 26, 27)).hex(),
    }, "exclusive read must stop after copying the first byte")

    original = execution.Machine.call

    def temporary_write(machine: execution.Machine, name: str, *args: object) -> object:
        if len(machine.loans) > 1:
            machine.events.extend((("W", 4, 99), ("W", 4, 24)))
        return original(machine, name, *args)

    with patch.object(execution.Machine, "call", temporary_write):
        _reject_execution(lambda: controls(programs, mixed=True), "access prefix")
    writes[0]["value"] = _literal(3)
    _reject_execution(lambda: controls(programs), "wrong access")
    writes[0]["value"] = _literal(1)
    last = writes.pop()
    _reject_execution(lambda: controls(programs), "did not refuse")
    writes.append(last)
    machine = execution.Machine(programs["first_slice"], bytearray(8), origin=(1 << 36) - 8)
    machine.call("nested", execution.Span(0, 8, True))
    ensure(machine.arena == bytes(range(1, 9)), "last address in physical memory should remain writable")
    # Capability faults precede the policy check. The failed invocation
    # leaves only the first seven writes visible to the trapped machine.
    machine = execution.Machine(programs["first_slice"], bytearray(8))
    with machine.reserve(execution.Span(7, 1, False)):
        _reject_execution(lambda: machine.call("nested", execution.Span(0, 7, True)), "bounds exceeded")
    ensure(machine.arena == bytes(range(1, 8)) + b"\0", "trap history changed")


def _packet_memory() -> None:
    inputs = {
        "empty": "56005a01", "full": "56041e0110203040", "partial": "56026b011122dead",
        "short": "56005a", "bad-magic": "00005a01", "oversized": "5605010100000000",
        "checksum": "560200011122", "overlap": "56005a01", "bad-flags-and-oversized": "56050000",
    }
    calls = [{"case": name, "input": data, "before": "00" * 8} for name, data in inputs.items()]
    events = execution.expected_packet_memory(calls)
    scrub = [("W", i, 0) for i in range(64, 72)]
    ensure(events["short"] == events["overlap"] == [], "framing refusal accessed arena bytes")
    for name, data in inputs.items():
        if name in ("short", "overlap"):
            continue
        octets = bytes.fromhex(data)
        header = [("R", 128 + i, b) for i, b in enumerate(octets[:4])]
        ensure(events[name][:12] == scrub + header, "header read precedes scrub")
        if name in ("bad-magic", "oversized", "bad-flags-and-oversized"):
            ensure(len(events[name]) == 12, "invalid header reached payload")
    ensure(events["checksum"][12:] == [("R", 132, 17), ("R", 133, 34)], "checksum rejection copied bytes")
    ensure(events["partial"][12:] == [
        ("R", 132, 17), ("R", 133, 34),
        ("W", 64, 86), ("W", 65, 2), ("W", 66, 107), ("W", 67, 1),
        ("R", 132, 17), ("W", 68, 17), ("R", 133, 34), ("W", 69, 34),
    ], "payload checksum and copy accesses must be distinct")
    # Removing a zero store can preserve the final bytes and the entire footprint.
    altered = deepcopy(events)
    del altered["full"][0]
    with patch.object(execution, "_packet_case", side_effect=lambda _, case: altered[case["case"]]):
        _reject_execution(lambda: execution.packet_checks({}, calls), "ordered backing")


def _packet_differential() -> None:
    # A tiny synthetic empty-payload result exercises the target comparison
    # without including any emitted HoldFast terms in the repository.
    sub = {"op": "cap_narrow", "cap": {"op": "var", "name": "dst"}, "args": [_literal(4), _literal(0)],
           "bounds_checked": True, "widens_bounds": False}
    ro = {"op": "cap_attenuate", "cap": sub, "keep_read": True, "keep_write": False, "raises_perms": False}
    payload = {"op": "construct_value", "ctor": "ValidatedPacket", "args": [_literal(0), ro]}
    result = {"op": "construct_value", "ctor": "Ok", "args": [payload]}
    body = {"op": "ret", "value": result, "loans_restored": True}
    functions = {"PrepareAndValidatePacket": {"frame": {"body": body}, "result_type": "Result",
                 "parameters": [{"mode": "ref", "name": "dst"}, {"mode": "in", "name": "pkt"}]}}
    view = {"base": 68, "cursor": 68, "length": 0, "perm_read": 1, "perm_write": 0, "tag": 1}
    case = {"case": "empty", "input": "56005a01", "before": "ab" * 8, "after": "ab" * 8, "copied": 0,
            "error": 0, "backing_reads": [], "backing_writes": [], "mismatches": [], "view": view}
    execution._packet_case(functions, case)
    _reject_execution(lambda: execution.packet_boundary_checks(functions), "boundary mismatch")
    _reject_execution(lambda: execution.packet_checks(functions, [case]), "complete first-slice")
    altered = case | {"view": view | {"cursor": 132}, "mismatches": ["view.cursor"]}
    execution.packet_control(functions, [case], [altered], "empty", "view.cursor")
    _reject_execution(lambda: execution.packet_control(functions, [case], [case], "empty", "view.cursor"),
                      "did not change")
    for key, changed in (("after", "00" * 8), ("backing_reads", [128]), ("error", False),
                         ("copied", 1), ("view", view | {"perm_write": 1})):
        _reject_execution(lambda k=key, v=changed: execution._packet_case(functions, case | {k: v}), key)
    sub["cap"] = {"op": "var", "name": "pkt"}
    _reject_execution(lambda: execution._packet_case(functions, case), "misdirected")
    ro["keep_write"] = True
    _reject_execution(lambda: execution._packet_case(functions, case), "attenuation")


def _copy_guard_refusals() -> None:
    def guard(arity: int) -> dict[str, Any]:
        parameters = [{"name": name, "mode": "in"} for name in ("ring", "meta")]
        parameters.extend({"name": str(i), "mode": "byval"} for i in range(arity))
        body = {"op": "ret", "loans_restored": True, "value": {"op": "const_bool", "literal": False}}
        return {"parameters": parameters, "frame": {"body": body}}

    functions = {"CanSubmit": guard(5), "CanTake": guard(1)}
    ensure(execution.copy_guard_checks(functions) == {"CanSubmit": 2, "CanTake": 2},
           "guard paths include both empty cursors and both generation refusals")
    body = functions["CanTake"]["frame"]["body"]
    body["value"] = _literal(0)
    _reject_execution(lambda: execution.copy_guard_checks(functions), "guard failed")
    body["value"] = {"op": "var", "name": "CAPACITY"}
    _reject_execution(lambda: execution.copy_guard_checks(functions), "unbound")
    body["value"] = {"op": "const_bool", "literal": False}
    read = {"op": "mem_read", "cap": {"op": "var", "name": "meta"}, "index": _literal(0)}
    functions["CanTake"]["frame"]["body"] = {"op": "seq", "stmts": [{"op": "eval_stmt", "expr": read}, body]}
    _reject_execution(lambda: execution.copy_guard_checks(functions), "before metadata access")


def _copy_entry_authority() -> None:
    def field(name: str) -> execution.Node:
        return {"op": "read_field", "target": {"op": "var", "name": "meta"}, "field": name}

    def guard(arity: int) -> execution.Node:
        parameters = [{"name": name, "mode": "ref"} for name in ("ring", "meta")]
        parameters.extend({"name": str(i), "mode": "byval"} for i in range(arity - 2))
        refusal = {"op": "ret", "loans_restored": True, "value": {"op": "const_bool", "literal": False}}
        size = {"op": "scalar_binary", "operator": "<", "left": field("Length"),
                "right": {"op": "var", "name": "META_BYTES"}}
        limit = {"op": "eval_stmt", "expr": size}
        write = {"op": "branch", "cond": field("CanWrite"), "then": limit, "else": refusal}
        read = {"op": "branch", "cond": field("CanRead"), "then": write, "else": refusal}
        return {"parameters": parameters, "frame": {"body": read}}

    functions = {"Submit": guard(10), "Take": guard(7)}
    observed = execution.copy_entry_checks(functions)
    ensure(observed["Submit"] == observed["Take"] == [
        "refused_no_rights", "refused_write_only", "refused_read_only", "blocked_at_META_BYTES",
    ], "the complete descriptor must reach the unsupported constant on both entry paths")
    frame = functions["Take"]["frame"]
    body = frame["body"]
    body["then"]["then"]["expr"]["right"]["name"] = "CAPACITY"
    _reject_execution(lambda: execution.copy_entry_checks(functions), "unbound")
    body["then"]["then"] = body["else"]
    _reject_execution(lambda: execution.copy_entry_checks(functions), "permission verdict")
    for effect in ({"op": "eval_stmt", "expr": field("Length")},
                   {"op": "place_write", "place": "ring.Generation", "operator": "=", "value": _literal(1)}):
        frame["body"] = {"op": "seq", "stmts": [effect, body]}
        _reject_execution(lambda: execution.copy_entry_checks(functions), "guard effects")


def _native_constants() -> None:
    declaration = b"public const usize SIZE = 1024usize;"
    source = declaration + b"\nSIZE"
    site = [len(declaration) + 1, len(source)]
    slot = {"op": "var", "site_id": "load#var:1", "span": site, "name": "SIZE"}
    constant = {"op": "const_nat", "site_id": "load#constant:1", "span": site,
                "constant": "SIZE", "literal": "1024", "type": "usize"}

    def fixture(value: dict[str, Any]) -> dict[str, Any]:
        fn = {"name": "Load", "frame": {"spill_slots": [], "body": value}}
        return {"functions": [fn], "erased_ir": {"functions": [fn]}, "module": "Examples.CopyService",
                "erased_proof_declarations": [], "erased_proof_sites": []}

    baseline, doc = fixture(slot), fixture(constant)
    row = {"type": "usize", "literal": "1024", "span": [0, len(declaration)]}
    doc["erased_ir"]["constants"] = {"SIZE": row}
    check = holdfast_native_ir._check_extensions
    ensure(check(doc, baseline, source)["uses"] == 1, "missing authored constant use")
    for change in ({"type": "u32"}, {"literal": "4"}, {"span": [1, len(declaration)]}):
        altered = deepcopy(doc)
        altered["erased_ir"]["constants"]["SIZE"].update(change)
        altered["erased_ir"]["functions"][0]["frame"]["body"].update(change)
        _reject_execution(lambda d=altered: check(d, baseline, source), "authored module constants")
    for key, value, reason in (
        ("type", "u32", "typed constant use"), ("literal", True, "typed constant use"),
        ("constant", "OTHER", "unbound constant"), ("span", [False, len(source)], "source span"),
        ("site_id", "unrelated", "schema 1 projection"),
    ):
        changed = deepcopy(doc)
        changed["erased_ir"]["functions"][0]["frame"]["body"][key] = value
        _reject_execution(lambda d=changed: check(d, baseline, source), reason)


def _conversion_arms() -> None:
    check = holdfast_native_ir._check_arm
    slot = {"name": "b", "type": "u8", "slot": 1, "slot_kind": "int"}
    slots = [{"name": "v"}, slot]
    for ctor, source, binding, returned in (
        ("Ok", b"Ok(b) => { return b; }", slot, {"op": "var", "name": "b"}),
        ("Err", b"Err(_) => { return 0u8; }", None, {"op": "const_nat", "literal": "0"}),
    ):
        arm: dict[str, Any] = {
            "op": "branch_arm", "ctor": ctor, "bindings": [binding], "pattern_kind": "constructor_pattern",
            "span": [0, len(source)], "body": {"op": "seq", "stmts": [{"op": "ret", "value": returned}]},
        }
        check(arm, "LowByte", slots, source)
        for key, value, reason in (
            ("bindings", [], "binding" if ctor == "Ok" else "wildcard"),
            ("span", [1, len(source)], "authored arm"), ("body", {"op": "nop"}, "arm statements"),
            ("body", {"op": "seq", "stmts": [{"op": "ret", "value": _literal(1)}]}, "conversion"),
        ):
            _reject_execution(lambda a=arm | {key: value}, s=source: check(a, "LowByte", slots, s), reason)
        _reject_execution(lambda a=arm, s=source: check(a, "LowByte", [{}, slot | {"slot": True}], s),
                          "conversion payload frame slot")


def _slot_tests() -> None:
    source = b"st is Free"
    test = {"op": "pattern_test", "pattern_kind": "constructor_pattern", "span": [0, len(source)]}
    fn: dict[str, Any] = {"name": "Test", "frame": {"body": test, "spill_slots": []}}
    baseline = {"functions": [fn], "erased_proof_sites": [], "erased_proof_declarations": []}

    def check(**changes: object) -> dict[str, int]:
        current = deepcopy(fn)
        current["frame"]["body"].update({"ctor": "Free", "bindings": []} | changes)
        doc = {**baseline, "module": "Examples.CopyService", "erased_ir": {"constants": {}, "functions": [current]}}
        return holdfast_native_ir._check_extensions(doc, baseline, source)

    ensure(check()["tests"] == 1, "missing slot constructor test")
    _reject_execution(lambda: check(ctor="Writing"), "authored slot test")
    _reject_execution(lambda: check(bindings=[None]), "slot test bindings")
    _reject_execution(lambda: check(span=[0, 2]), "authored slot test")


def _copy_gaps_and_limits() -> None:
    missing = {"op": "var", "name": "CAPACITY"}
    arm = {"op": "branch_arm", "pattern_kind": "constructor_pattern", "body": {"op": "nop"}}
    test = {"op": "pattern_test", "pattern_kind": "constructor_pattern", "value": missing}
    body = {"op": "branch_match", "scrutinee": test, "arms": [arm]}
    functions = {"choose": {"frame": {"body": body, "spill_slots": []}, "parameters": []}}
    ensure(holdfast_native_ir._copy_gaps(functions) == {
        "unbound_names": ["CAPACITY"], "missing_constructor_patterns": ["choose"],
        "empty_match_bodies": ["choose"],
    }, "missing copy semantics are reported without guessing")
    machine = execution.Machine(functions, bytearray())
    _reject_execution(lambda: machine.call("choose"), "branch_match")
    _reject_execution(lambda: machine._expr(missing, {}), "unbound")
    _reject_execution(lambda: machine._expr(test, {}), "pattern_test")
    sub = {"op": "scalar_intrinsic", "intrinsic": "WrappingSub", "target": _literal(0), "args": [_literal(1)]}
    ensure(machine._expr(sub, {}) == 0xFFFFFFFF, "unsigned ring subtraction wraps at 32 bits")
    loop = {"op": "loop_bounded", "iter": "i", "start": _literal(0), "end": _literal(2**63),
            "body": {"op": "nop"}}
    _reject_execution(lambda: machine._statement(loop, {}), "budget exceeded")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-ir-exact-replay", _exact_replay),
        Case("holdfast-native-ir-refuses-stale-and-substituted-identities", _identity_refusals),
        Case("holdfast-native-ir-profile-editions", _profile_editions),
        Case("holdfast-native-ir-assembler-references", _abi_references),
        Case("holdfast-native-ir-staging-refuses-substituted-source", _staging_rejects_mixed_source),
        Case("holdfast-native-ir-refuses-inventory-and-acceptance-overclaims", _summary_refusals),
        Case("holdfast-native-ir-refuses-consistent-but-invalid-observation-drift", _observation_refusals),
        Case("holdfast-native-ir-local-raw-reader-synthetic-controls", _raw_reader_synthetic_controls),
        Case("holdfast-native-ir-static-call-and-frame-bindings", _call_frame_controls),
        Case("holdfast-native-ir-static-frame-bounds", _frame_bounds),
        Case("holdfast-native-ir-finite-range-shapes", _finite_range_shapes),
        Case("holdfast-native-ir-required-call-frame-observations", _call_frame_observations),
        Case("holdfast-native-ir-raw-replay-identity", _raw_replay_identity),
        Case("holdfast-native-ir-pilot-replay-identity", _pilot_replay_identity),
        Case("holdfast-native-ir-packet-and-payload-proof-identity", _client_proof_identity),
        Case("holdfast-native-ir-service-proof-identity", _service_identity),
        Case("holdfast-native-ir-frame-and-packet-inputs", _trace_inputs),
        Case("holdfast-native-ir-checked-frame-exports", _frame_export),
        Case("holdfast-native-ir-prepared-qualifications", _prepared_native),
        Case("holdfast-native-ir-optimizer-export-bindings", _optimizer_proofs),
        Case("holdfast-native-ir-copy-service-receipts", _copy_service_receipts),
        Case("holdfast-native-ir-caller-save-words-and-prefixes", _caller_saves),
        Case("holdfast-native-ir-spill-layout", _spill_layout),
        Case("holdfast-native-ir-register-spans", _register_spans),
        Case("holdfast-native-ir-optimizer-index-control", _optimizer_index),
        Case("holdfast-native-ir-annotated-frame-inputs", _erasure_inputs),
        Case("holdfast-native-ir-trace-certificates", _trace_proofs),
        Case("holdfast-native-ir-service-dispatch", _service_dispatch),
        Case("holdfast-native-ir-retained-execution", _execution_receipts),
        Case("holdfast-native-ir-execution-span-authority", _execution_spans),
        Case("holdfast-native-ir-static-span-authority", _static_span_authority),
        Case("holdfast-native-ir-packet-differential", _packet_differential),
        Case("holdfast-native-ir-packet-memory", _packet_memory),
        Case("holdfast-native-ir-byte-history-controls", _client_history_controls),
        Case("holdfast-native-ir-guarded-byte-histories", _guarded_histories),
        Case("holdfast-native-ir-copy-guard-refusals", _copy_guard_refusals),
        Case("holdfast-native-ir-copy-entry-authority", _copy_entry_authority),
        Case("holdfast-native-ir-authored-module-constants", _native_constants),
        Case("holdfast-native-ir-positional-conversion-payloads", _conversion_arms),
        Case("holdfast-native-ir-authored-slot-tests", _slot_tests),
        Case("holdfast-native-ir-copy-interpretation-gaps", _copy_gaps_and_limits),
    ]
