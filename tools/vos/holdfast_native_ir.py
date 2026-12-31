# SPDX-License-Identifier: Apache-2.0
"""Reader for the pinned HoldFast Stage 0 IR development evidence.

The producer still owns source interpretation and the kernel replay. This
reader checks retained structural inventories and identities offline. Raw
exports also support bounded comparisons with the development clients.
"""

import gzip
import hashlib
import json
import re
from collections.abc import Iterator, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any, Final, cast

from vos import (
    holdfast_handoff_census,
    holdfast_native_copy,
    holdfast_native_execution,
    holdfast_native_history,
    holdfast_native_opt,
    holdfast_native_registers,
    holdfast_native_service,
    holdfast_native_slots,
    holdfast_native_work,
    holdfast_pin,
    holdfast_stream,
)
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

SCHEMA: Final = "verifiedos-holdfast-native-ir/1"
_SCOPE: Final = "holdfast-native-stage0-ir-v1"
_OBSERVATION_SCHEMA: Final = "verifiedos-holdfast-native-ir-observations/2"
_V2_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/3"
_SLOT_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/4"
_CLIENT_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/5"
_SERVICE_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/6"
_TRACE_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/7"
_GUARDED_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/8"
_OPTIMIZER_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/9"
_ALLOCATION_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/10"
_WINDOW_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/11"
_ROUTE_OBSERVATIONS: Final = "verifiedos-holdfast-native-ir-observations/12"
# The service proof folds local slices into indexed accesses. Keep the
# payload and slot projections to check narrowing, spills and word access.
_PROJECTIONS: Final = {
    "packet": ("first_slice", "b0dea4ee149c501554e1bf26909fdf0e232f4b388f4eebf66de0850e15bbbf04"),
    "payload": ("copy_service", "b51d79697827bfa5693e0c90f7ed084f3ba72e1e240f2f76e406d813772a6d0e"),
}
_PACKET_PROJECTION: Final = "c05cf7adbec9e95bbd0479688cc5fb842bbf83912e7aaeabcf9857655db9d43a"
# The dispatcher lists the checksum before the copy, reversing their declaration order.
_PACKET_FUNCTIONS: Final = ("ComputePacketChecksum", "CopyPacketToDst", "PrepareAndValidatePacket")
_PACKET_ACCESSES: Final = "f10b8af82128e7e007670875e6e2105b0edd2ae72ffd55d8f4155bec6e2316ec"
_FRAME_INPUTS: Final = {
    "first_slice": "ac6d3d327a0638b1629ed8b190e75e3a8dcd41894b2a7ccee219f5c38919c6ff",
    "copy_service": "703162bfeb19161e3a20b29e3e7ebca2875b4ebce3d2adb9f77f67196585cedd",
}
_GUARDED_PACKET_ACCESSES: Final = "5dbfdda5fc3cd562eb4ea3637dc357d1a53266aab455ba9b967f0d523520a776"
_GUARDED_EXTRACTION: Final = "287cf11995ae2bebec8a4fc64cb935a271d0f17870302f91a96b235cb3b7b052"
_GUARDED_ML: Final = "7e841ec8fbeb9611e6d942476110bf388cd3d48c9e9f4e50098a7f5431e0ff01"
_GUARDED_FRAME_INPUTS: Final = {
    "first_slice": "5ceb04f7e5c15cf9318693a66fb4f1ad0a5b06a68a8a76952007952d1273e585",
    "copy_service": "d89fdf4e0e1cea22068e50c646092710d31fa82e36971642dc8691fb44e9b7e1",
}
_ERASED_CLIENTS: Final = {
    "first_slice": "59c5a7dbbdad537f9630a554c459f4d0d2368bf788b6aaee7812f6bd4753283e",
    "copy_service": "1f949d5e7983ba7a7bf42c102e9aa03a0f1d5277810b2e7197ef8ab1d45659cc",
}
_ANNOTATED_CLIENTS: Final = {
    "first_slice": "b2c0ff6a9365a9ad6e9ff6bc7c80c45e2d9a952e0a5ed2fc1298038250b30e38",
    "copy_service": _ERASED_CLIENTS["copy_service"],
}
# The occupancy and generation postconditions move service source coordinates
# in both exports and the embedded modules. The projection stays identical.
_COPY_ERASED: Final = "028c8a6c9f591537f234e726ff13d379b31cb25657602aa05d62622012976787"
_WINDOW_FRAMES: Final = {
    **_GUARDED_FRAME_INPUTS,
    "copy_service": "2d81658c956d87ef36a843296fa304e820a7b1917f0368f8f0b41b36d20ba618",
}
_FRAME_TABLES: Final = {
    "first_slice": "0de079aba9972f34dd2e382e21a028521be131c7cf7764b310d2ac854a4f722e",
    "copy_service": "09571e13c60d1f7139b27b6688f493c776612cf4ba754b7b711020d90fee1755",
}
_FRAME_THEOREMS: Final = (
    "StageFrames.upper", "StageFrames.attained", "StageFrames.sufficient", "StageProjection.observations",
    "StageJSON.malformed", "StageExport.observations", "StageAuthority.trace_authority",
    "StageAuthority.frame_trace", "StageAuthority.replay_history", "StageAuthority.checked_execution",
    "StageAuthority.represented_execution", "StageAuthority.history_controls", "client_histories", "projected_frames",
)
_GUARDED_FRAME_THEOREMS: Final = (
    *_FRAME_THEOREMS[:-2], "StageGuard.exact_run", "StageGuard.controls", "StageEntry.initialized_roots",
    "StageEntry.correspondence", "StageEntry.publication", "StageEntry.entry_controls", "StageDepth.finite",
    "StageDepth.completes", "StageDepth.refusal", "StageDepth.controls", *_FRAME_THEOREMS[-2:],
    "StageErasure.ordered", "StageErasure.projection", "StageErasure.execution", "StageErasure.controls",
    "client_erasure",
)
_TRACE_THEOREMS: Final = ("StageTrace.forget_events", "StageTrace.trace_memory")
_TRACE_SOURCES: Final = (
    "tools/rocq/native_service_history.v", "tools/rocq/native_stage0_authority.v", "tools/rocq/native_stage0_export.v",
    "tools/rocq/native_stage0_frames.v", "tools/rocq/native_stage0_packet_helpers.v", "tools/rocq/native_stage0_projection.v",
    "tools/rocq/native_stage0_trace.v", "tools/rocq/packet_entry_bridge.v", "tools/rocq/packet_entry_exclusion.v",
    "tools/toolchain/native_service_driver.ml", "tools/toolchain/native_service_observations.py",
    "tools/toolchain/native_stage0_frames.py", "tools/toolchain/native_stage0_projection.py", "tools/toolchain/packet_entry.py",
)
_PILOT_CLIENTS: Final = {"first_slice": "packet-ir.json", "copy_service": "copy-ir.json"}
_LEGACY_OBSERVATION_SCHEMA: Final = "verifiedos-holdfast-native-ir-observations/1"
_PRE_BOUNDARY_EXECUTION: Final = frozenset((
    holdfast_handoff_census.CONTRACT_REVISION, holdfast_handoff_census.REVIEWED_REVISION,
))
_PRE_AUTHORITY_EXECUTION: Final = _PRE_BOUNDARY_EXECUTION | {
    holdfast_handoff_census.RECONSTRUCTION_REVISION, holdfast_handoff_census.CLIGHT_REVISION,
}
_AUTHORITY_FAMILIES: Final = ("frame", "branch", "loop", "capability", "write")
# These retained observations predate call and frame-slot validation.
_LEGACY_REVISIONS: Final = frozenset((
    "3476540ad1f9ecd85de367dc329e21ab4ba3855c",
    "3969cf3d1df68c61657c6f57594b3d001b968030",
    "72816185b77746ce789660e8e30a172abdb9dcce",
    "94a5d8832267a9db640c1b575ca7a3315ab74b15",
))
# Runtime slot representations used by the two selected clients.
_SLOT_REPRESENTATIONS: Final = {
    "Span": "cap", "RingHeader": "int", "SlotState": "int", "u8": "int",
    "u32": "int", "usize": "int", "bool": "int",
}
_SOURCE_PRODUCER: Final = "tools/toolchain/native_stage0_ir.py"
_SOURCE_PATHS: Final = (
    "examples/first_slice.hf",
    "examples/copy_service.hf",
    "tools/rocq/native_stage0_ir.v",
    _SOURCE_PRODUCER,
)
_ISA_PROFILE: Final = "docs/hardware/isa-profile.md"
# The [profile](../../docs/hardware/isa-profile.md#6-exclusions) renamed the excluded
# compressed profile (7d7f1ea53) and updated the RVY comparison of two exclusions
# (361771847). The [vector and matrix comparisons](../../docs/hardware/isa-profile.md#2-adopted-extensions)
# changed at d4c453e1f and c5daa7756. The [dictionary layout](../../docs/hardware/isa-profile.md#11-the-instruction-encoding)
# changed at ee2be16b1. Commit 3a628301f updated only the RVY draft comparison
# notes without amending the profile. Stage 0 interprets scalar IR before
# instruction selection or dictionary encoding. Only named producers can use
# these historical inputs.
_BEFORE_RENAME: Final = "9b2ef2770a8092319e5fe3ec5a99efc9d1babc02d47ae2f85766f347f39945e1"
_AFTER_RENAME: Final = "cd21abe4399eaeb4ccbbf6a3b88452effead7e3b0df3a631caec58094c1c7f20"
_RVY_COMPARISON: Final = "d13537a7ffb18e54097a7dce207e07399c40a6f5abe6f0ae2149e090c971564a"
_VECTOR_MATRIX_COMPARISON: Final = "b864fa861ba3caffad574d6a6333405c2b9c606028b04353c04cf8bc5011def9"
_DICTIONARY_LAYOUT: Final = "20ac639edf8bcd68a3e39ebcd3015cd21ae06d8d3e9bdb9366c48f3e417b7afd"
_RVY_DRAFT_REFRESH: Final = "8a27e25023936895603d981c409991493b29522f3518f405bbf5ac8ced8fdeb4"
_PROFILE_EDITIONS: Final = (
    _BEFORE_RENAME, _AFTER_RENAME, _RVY_COMPARISON, _VECTOR_MATRIX_COMPARISON,
    _DICTIONARY_LAYOUT, _RVY_DRAFT_REFRESH,
)
_RETAINED_PROFILES: Final = {
    "72816185b77746ce789660e8e30a172abdb9dcce": _BEFORE_RENAME,
    holdfast_handoff_census.REVIEWED_REVISION: _BEFORE_RENAME,
    "6bd31752d5834781dab8b3a5d3996bac2c4bf29b": _AFTER_RENAME,
    "724b31752fe7c17d5f1d810c5c037b30aaa59884": _RVY_COMPARISON,
    "33a470e70bc8e9dbbf469a0fa16fd9be26004662": _RVY_COMPARISON,
    "0e19e94150f5d3c7faedb87ffd53b7b3ac5ec619": _RVY_COMPARISON,
    "a7980fcfa2b7b06a6508341a07cd735549745c27": _RVY_COMPARISON,
    holdfast_handoff_census.SLOT_REVISION: _VECTOR_MATRIX_COMPARISON,
    holdfast_handoff_census.DECISION_REVISION: _VECTOR_MATRIX_COMPARISON,
    holdfast_handoff_census.HEADER_REVISION: _DICTIONARY_LAYOUT,
    holdfast_handoff_census.REJECTION_REVISION: _DICTIONARY_LAYOUT,
    holdfast_handoff_census.COVERAGE_REVISION: _DICTIONARY_LAYOUT,
    holdfast_handoff_census.PACKET_SUCCESS_REVISION: _DICTIONARY_LAYOUT,
}
# The CheriAsm migration changed only the two assembler references in the
# [ABI](../../docs/implementation/contracts/purecap-abi.md) at 493ca00b3.
_ABI: Final = "docs/implementation/contracts/purecap-abi.md"
_PRE_CHERIASM_ABI: Final = "7852e758bf9f101e9b123a32825e0ff0577e95b7cf3f4a57ae18ec1e7399b9bc"
_CHERIASM_ABI: Final = "0386346266656d42d5aedee7dd4d6d010167feb4755247de03b80a965e000d87"
_PRE_CHERIASM_REVISIONS: Final = frozenset(_RETAINED_PROFILES) | {
    holdfast_handoff_census.PACKET_INSTANCE_REVISION, holdfast_handoff_census.PACKET_EXECUTION_REVISION,
}
_TARGET_PATHS: Final = (_ISA_PROFILE, _ABI, "model/config/verifiedos.json")
_FAMILIES: Final = ("value", "read", "write", "capability", "sequence", "branch", "loop", "frame", "call")
# Closed *observed* operation inventory for the two selected release clients,
# not an admission profile for arbitrary future Stage 0 modules.
_OPERATIONS: Final = {
    "value": frozenset(("const_bool", "const_nat", "const_unit", "construct_union", "construct_value",
                        "ret", "scalar_binary", "scalar_intrinsic", "scalar_unary", "val_assign", "var")),
    "read": frozenset(("cap_disjoint", "mem_read", "read_field")),
    "write": frozenset(("mem_copyprefix", "mem_fill", "mem_write", "place_write")),
    "capability": frozenset(("cap_attenuate", "cap_borrow", "cap_move", "cap_narrow", "cap_spill")),
    "sequence": frozenset(("eval_stmt", "nop", "proof_ghost", "seq")),
    "branch": frozenset(("branch", "branch_arm", "branch_match", "fail_exit", "pattern_test",
                         "short_circuit_branch")),
    "loop": frozenset(("loop_bounded",)),
    "frame": frozenset(("frame",)),
    "call": frozenset(("call_static",)),
}
_CLIENTS: Final = {
    "first_slice": ("HoldFast.FirstSlice", (
        "WritePacket8", "PrepareSliceHeader", "CopyPacketToDst", "ComputePacketChecksum",
        "PrepareAndValidatePacket",
    )),
    "copy_service": ("Examples.CopyService", (
        "RingOccupancy", "ViewValid", "SlotIndex", "PayloadLimit", "CanTransitionSlot",
        "StepSlotTransition", "SlotStateCode", "DecodeSlotState", "LowByte", "WriteU32",
        "ReadU32", "UsizeToU32", "WriteSlotStateBytes", "InitGeneration", "HasLiveRequestId",
        "CanSubmit", "Submit", "CanTake", "CopyStagedPrefix", "Take",
    )),
}
_THEOREMS: Final = (
    "stage0_erasure_preserves_semantics",
    "stage0_frame_preserves_disjoint_store",
    "stage0_capability_no_forgery",
    "stage0_loop_bounded_terminates",
    "stage0_branch_restores_loans_every_exit",
    "stage0_census_rejects_unknown_op",
    "stage0_call_preserves_caller_frame",
    "stage0_integer_spill_breaks_tag_refused",
)
_CONTROLS: Final = (
    "unknown_ir_op_refused",
    "capability_bound_widening_refused",
    "integer_capability_spill_refused",
    "unbounded_loop_refused",
    "missing_error_exit_restoration_refused",
)
_NON_ACCEPTANCE: Final = ("artifact_accepted", "production_admission", "full_machine_refinement_closed")
_PACKET_CONTROLS: Final = (("perturbed-empty-view-origin", "empty"), ("perturbed-full-view-origin", "full"),
                           ("perturbed-writable-partial-view", "partial"))
_DEPLOYED_CLAIMS: Final = {
    "Q25ba": ("entry_descriptor_validity", "packet_functional_result", "returned_view_authority"),
    "Q25bb": ("copy_service_exact_image_admission", "copy_service_installed_wiring", "copy_service_target_envelopes"),
}
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_REVISION: Final = re.compile(r"[0-9a-f]{40}")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _obj(value: object, label: str) -> dict[str, Any]:
    _require(isinstance(value, dict), f"{label}: expected JSON object")
    return cast(dict[str, Any], value)


def _array(value: object, label: str) -> list[Any]:
    _require(isinstance(value, list), f"{label}: expected JSON array")
    return cast(list[Any], value)


def _json(raw: bytes, label: str) -> dict[str, Any]:
    return _obj(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object), label)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _equal(actual: object, expected: object, label: str) -> None:
    # JSON identities distinguish booleans and integers, unlike ==.
    _require(_canonical(actual) == _canonical(expected), f"{label} mismatch")


def _manifest(path: Path, expected: str) -> dict[str, Any]:
    raw = path.read_bytes()
    _require(_SHA256.fullmatch(expected) is not None and _sha(raw) == expected,
             f"manifest SHA-256 mismatch: {path}")
    return _obj(_json(raw, str(path)).get("files"), "manifest.files")


def _member(path: Path, files: Mapping[str, Any], name: str, *, compressed: bool = False) -> bytes:
    entry = _obj(files.get(name), name)
    _require(entry.get("path") == name and entry.get("encoding") == ("gzip" if compressed else "identity"),
             f"{name}: unexpected path or encoding")
    source = path.parent / name
    _require(source.resolve().is_relative_to(path.parent.resolve()), f"{name}: member escapes bundle")
    raw = read_record(source)
    if compressed:
        _equal(entry.get("stored_bytes"), len(raw), f"{name} stored size")
        _equal(entry.get("stored_sha256"), _sha(raw), f"{name} stored digest")
        raw = gzip.decompress(raw)
    _equal(entry.get("bytes"), len(raw), f"{name} size")
    _equal(entry.get("sha256"), _sha(raw), f"{name} content digest")
    return raw


def _nodes(tree: object) -> Iterator[dict[str, Any]]:
    """Walk every container rather than trusting a producer's traversal keys."""
    if isinstance(tree, dict):
        if "op" in tree or "rule_family" in tree:
            yield cast(dict[str, Any], tree)
        for value in tree.values():
            yield from _nodes(value)
    elif isinstance(tree, list):
        for item in tree:
            yield from _nodes(item)


def _erase(tree: object) -> object:
    """Only a sequence's statement list can lose elements during erasure."""
    if isinstance(tree, dict):
        _require(tree.get("op") != "proof_ghost", "proof ghost outside instruction list")
        if tree.get("op") == "seq":
            statements = _array(tree.get("stmts"), "sequence statements")
            tree = tree | {"stmts": [item for item in statements
                                     if not (isinstance(item, dict) and item.get("op") == "proof_ghost")]}
        return {key: _erase(value) for key, value in tree.items()}
    if isinstance(tree, list):
        return [_erase(item) for item in tree]
    return tree


def _census(ir: Mapping[str, Any], *, erased: bool) -> dict[str, object]:
    counts = dict.fromkeys(_FAMILIES, 0)
    sites: set[str] = set()
    for node in _nodes(ir):
        family, op, site = node.get("rule_family"), node.get("op"), node.get("site_id")
        _require(isinstance(family, str) and family in _OPERATIONS
                 and isinstance(op, str) and op in _OPERATIONS[family],
                 "unknown Stage 0 operation or rule family")
        _require(not erased or op != "proof_ghost", "proof ghost remains after erasure")
        if not isinstance(site, str) or not site or site in sites:
            raise ValueError("missing or duplicate Stage 0 operation site")
        sites.add(site)
        counts[cast(str, family)] += 1
    return {
        "closed_families": list(_FAMILIES),
        "family_counts": counts,
        "total_nodes": sum(counts.values()),
        "unknown_sites": [],
    }


def _frame_counts(functions: list[Any]) -> dict[str, object]:
    counts = {"cap": 0, "int": 0}
    for raw in functions:
        fn = _obj(raw, "function")
        frame = _obj(fn.get("frame"), "function.frame")
        _require(frame.get("op") == "frame" and frame.get("function") == fn.get("name")
                 and frame.get("dynamic_allocation") is False,
                 "frame identity or static allocation mismatch")
        _equal(frame.get("integer_capability_spills"), 0, "frame integer capability spills")
        slots = _array(frame.get("spill_slots"), "frame.spill_slots")
        slot_kinds: dict[int, str] = {}
        for index, raw_slot in enumerate(slots):
            slot = _obj(raw_slot, "spill slot")
            kind = slot.get("slot_kind")
            if not isinstance(kind, str) or kind not in ("cap", "int"):
                raise ValueError("invalid spill slot kind")
            _equal(slot.get("slot"), index, "spill slot index")
            counts[kind] += 1
            slot_kinds[index] = kind
        for node in _nodes(frame):
            if node.get("op") in ("cap_move", "cap_spill") and "slot" in node:
                index = node["slot"]
                _require(type(index) is int and slot_kinds.get(index) == "cap"
                         and node.get("slot_kind", "cap") == "cap",
                         "capability operation references integer or absent spill slot")
    return {
        "passed": True,
        "dynamic_allocation_sites": [],
        "integer_capability_spill_sites": [],
        "functions_checked": len(functions),
        "total_cap_slots": counts["cap"],
        "total_int_slots": counts["int"],
    }


def _range_operand(value: object, slots: Mapping[str, dict[str, Any]]) -> None:
    """Recognize the integer bound expressions of the two released clients."""
    operand = _obj(value, "finite range operand")
    op = operand.get("op")
    if op == "const_nat":
        literal = operand.get("literal")
        _require((type(literal) is int and literal >= 0)
                 or (isinstance(literal, str) and re.fullmatch(r"[0-9]+", literal) is not None),
                 "finite range operand is not a natural literal")
    elif op in ("var", "read_field"):
        target = _obj(operand.get("target"), "finite range field target") if op == "read_field" else operand
        name = target.get("name")
        slot = slots.get(name) if isinstance(name, str) else None
        if target.get("op") != "var" or slot is None:
            raise ValueError("finite range operand lacks a named frame slot")
        if op == "var":
            _require(slot.get("slot_kind") == "int" and slot.get("type") in ("u8", "u32", "usize"),
                     "finite range variable is not an unsigned integer slot")
        else:
            _require(slot.get("slot_kind") == "cap" and slot.get("type") == "Span"
                     and operand.get("field") == "Length", "finite range field is not a span length")
    else:
        raise ValueError("unsupported finite range operand")


def _loop_shapes(functions: list[Any], ir: Mapping[str, Any]) -> None:
    """Check finite-range loop structure, not its termination or resource proof."""
    observed = 0
    for fn in functions:
        frame = fn["frame"]
        slots = {slot["name"]: slot for slot in frame["spill_slots"] if isinstance(slot.get("name"), str)}
        for node in _nodes(frame.get("body")):
            if node.get("op") != "loop_bounded":
                continue
            observed += 1
            _require(node.get("bounded") is True and node.get("bound_kind") == "finite_range"
                     and node.get("loans_restored_per_iter") is True,
                     "loop lacks the finite range or per-iteration loan declaration")
            _require(set(node) == {"op", "rule_family", "site_id", "span", "iter", "start", "end",
                                   "bounded", "bound_kind", "loans_restored_per_iter", "body"},
                     "finite range loop shape mismatch")
            iterator = node.get("iter")
            slot = slots.get(iterator) if isinstance(iterator, str) else None
            _require(slot is not None and slot.get("type") == "usize" and slot.get("slot_kind") == "int",
                     "finite range iterator lacks its integer frame slot")
            _range_operand(node["start"], slots)
            _range_operand(node["end"], slots)
            body = _obj(node["body"], "finite range body")
            _require(body.get("op") == "seq" and isinstance(body.get("stmts"), list),
                     "finite range body is not a statement sequence")
    _equal(observed, sum(node.get("op") == "loop_bounded" for node in _nodes(ir)), "loop frame census")


def _validate_client(
    name: str, doc: dict[str, Any], summary: object, source_sha: str, *, schema: int = 1,
) -> dict[str, object]:
    module, function_names = _CLIENTS[name]
    source_path = f"examples/{name}.hf"
    header = {"schema": schema, "scope": f"holdfast-native-stage0-ir-v{schema}", "module": module, "source_path": source_path,
              "source_sha256": source_sha}
    pre, post = (_obj(doc.get(key), key) for key in ("pre_erasure_ir", "erased_ir"))
    for ir in (doc, pre, post):
        _equal({key: ir.get(key) for key in header}, header, f"{name} source/module identity")
    functions = _array(post.get("functions"), "erased_ir.functions")
    _equal([_obj(fn, "function").get("name") for fn in functions], list(function_names),
           f"{name} function inventory")
    _equal(doc.get("functions"), functions, f"{name} function projection")
    pre_census = _census(pre, erased=False)
    post_census = _census(post, erased=True)
    _equal(_erase(pre), post, f"{name} proof erasure")
    removed = sum(node.get("op") == "proof_ghost" for node in _nodes(pre))
    proof_sites = _array(doc.get("erased_proof_sites"), "erased proof sites")
    _equal(len(proof_sites), removed, f"{name} erased proof sites")
    proof_declarations = _array(doc.get("erased_proof_declarations"), "erased proof declarations")
    frame_check = _frame_counts(functions)
    _equal(_frame_counts(_array(pre.get("functions"), "pre_erasure_ir.functions")), frame_check,
           f"{name} frame check before erasure")
    _loop_shapes(functions, post)
    erasure = {"byte_identical": True, "erased_ir_sha256": _sha(_canonical(post)),
               "ghost_nodes_removed": removed}
    measured: dict[str, object] = {"census": post_census, "pre_erasure_census": pre_census,
                                  "purecap_frame_check": frame_check, "proof_erasure": erasure}
    for label, value in measured.items():
        _equal(doc.get(label), value, f"{name} {label}")
    observed: dict[str, object] = measured | {
        "module": module, "source_path": source_path, "source_sha256": source_sha,
        "function_count": len(functions), "function_names": list(function_names),
        "erased_proof_declaration_count": len(proof_declarations),
        "erased_proof_site_count": removed,
    }
    if schema == 1:
        _equal(summary, observed, f"{name} report summary")
    return observed


def _check_argument(
    actual: object, formal: dict[str, Any], slots: dict[str, dict[str, Any]],
    caller_modes: dict[str, str], functions: dict[str, dict[str, Any]],
) -> str:
    arg = _obj(actual, "static call argument")
    op = arg.get("op")
    mode = arg.get("mode") if op == "cap_borrow" else "byval"
    _require(mode in ("ref", "in", "byval") and mode == formal.get("mode"), "static call borrow mode mismatch")
    if op == "cap_borrow":
        _require(mode in ("ref", "in"), "static call borrow mode mismatch")
        arg = _obj(arg.get("expr"), "borrowed argument")
        _require(arg.get("op") == "var" and isinstance(arg.get("name"), str), "borrowed argument lacks a named frame slot")
        _require(mode != "ref" or caller_modes.get(arg.get("name")) != "in",
                 "static call reborrows a read-only parameter for writing")
        op = arg["op"]
    if op == "var":
        var = arg.get("name")
        slot = slots.get(var) if isinstance(var, str) else None
        _require(slot is not None and (slot["type"], slot["slot_kind"]) == (formal.get("type"), formal.get("slot_kind")),
                 "static call argument slot or representation mismatch")
    elif op == "call_static":
        callee = arg.get("callee")
        nested = functions.get(callee) if isinstance(callee, str) else None
        _require(nested is not None and nested.get("result_type") == formal.get("type"),
                 "static call argument result type mismatch")
    else:
        _require(formal.get("slot_kind") == "int" and op in (
            "read_field", "const_nat", "construct_union", "scalar_binary", "mem_read", "scalar_intrinsic",
        ), "unexpected static call argument representation")
    return cast(str, mode)


def _call_order(edges: Mapping[str, set[str]]) -> list[str]:
    """Check acyclicity and order callees before their callers."""
    pending = dict(edges)
    order: list[str] = []
    while pending:
        leaves = {name for name, targets in pending.items() if not targets}
        _require(bool(leaves), "static call graph contains a cycle")
        order.extend(sorted(leaves))
        pending = {name: targets - leaves for name, targets in pending.items() if name not in leaves}
    return order


def _frame_bounds(functions: Mapping[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Bound simultaneous IR frames and slots along each static call path.

    Calls in sequence or in separate iterations reuse the caller's depth.
    Maxima are independent, with no physical stack layout or byte costs assumed.
    """
    edges = {name: {node["callee"] for node in _nodes(fn["frame"]) if node["op"] == "call_static"}
             for name, fn in functions.items()}
    bounds: dict[str, dict[str, int]] = {}
    for name in _call_order(edges):
        slots = functions[name]["frame"]["spill_slots"]
        local = {"frames": 1, "slots": len(slots),
                 "cap_slots": sum(slot["slot_kind"] == "cap" for slot in slots),
                 "int_slots": sum(slot["slot_kind"] == "int" for slot in slots)}
        bounds[name] = {key: count + max((bounds[target][key] for target in edges[name]), default=0)
                        for key, count in local.items()}
    return bounds


def _call_frames(functions: list[Any]) -> dict[str, Any]:
    """Resolve calls and named frame accesses in the two erased release clients."""
    by_name = {fn["name"]: fn for fn in functions}
    summary = {}
    edges: dict[str, set[str]] = {}
    for name, fn in by_name.items():
        frame = fn["frame"]
        slots: dict[str, dict[str, Any]] = {}
        for slot in frame["spill_slots"]:
            var = slot.get("name")
            _require(isinstance(var, str) and var and var not in slots,
                     "missing or duplicated frame slot name")
            rep = slot.get("type")
            _require(isinstance(rep, str) and _SLOT_REPRESENTATIONS.get(rep) == slot["slot_kind"],
                     "frame slot representation mismatch")
            slots[var] = slot
        params = _array(fn.get("parameters"), "function parameters")
        modes: dict[str, str] = {}
        formal_slots = []
        for index, raw in enumerate(params):
            param = _obj(raw, "parameter")
            var = param.get("name")
            slot = slots.get(var) if isinstance(var, str) else None
            mode = param.get("mode")
            if slot is None or not isinstance(mode, str) or mode not in ("byval", "in", "ref"):
                raise ValueError("invalid frame parameter")
            _equal(param, slot | {"mode": mode}, "parameter frame binding")
            _equal(param["slot"], index, "parameter frame position")
            modes[param["name"]] = mode
            formal_slots.append({"mode": mode, "slot_kind": param["slot_kind"]})
        callees: dict[str, int] = {}
        arguments = dict.fromkeys(("byval", "in", "ref"), 0)
        for node in _nodes(frame):
            op = node["op"]
            if op in ("cap_move", "cap_spill", "val_assign"):
                var = node.get("src" if op == "cap_spill" else "dst")
                slot = slots.get(var) if isinstance(var, str) else None
                kind = "int" if op == "val_assign" else "cap"
                _require(slot is not None and slot["slot_kind"] == node.get("slot_kind") == kind,
                         "assignment or spill slot representation mismatch")
                _equal(node.get("slot"), cast(dict[str, Any], slot)["slot"], "named assignment or spill slot")
            elif op == "call_static":
                target = node.get("callee")
                if not isinstance(target, str) or target not in by_name or node.get("preserves_caller_frame") is not True:
                    raise ValueError("unresolved static call or missing caller-frame contract")
                formals = _array(by_name[target].get("parameters"), "callee parameters")
                actuals = _array(node.get("args"), "static call arguments")
                _equal(len(actuals), len(formals), "static call arity")
                for arg, formal in zip(actuals, formals, strict=True):
                    arguments[_check_argument(arg, _obj(formal, "callee parameter"), slots, modes, by_name)] += 1
                callees[target] = callees.get(target, 0) + 1
        summary[name] = {"parameters": formal_slots, "callees": callees, "argument_modes": arguments}
        edges[name] = set(callees)
    _call_order(edges)
    return summary


_DECLARATION: Final = re.compile(rb"(?m)^public const (usize|u32) ([A-Z_]+) = ([0-9]+)\1;")
_CONVERSIONS: Final = {"LowByte": ("u8", "b"), "UsizeToU32": ("u32", "x")}
_NO_GAPS: Final[dict[str, list[str]]] = {
    "empty_match_bodies": [], "missing_constructor_patterns": [], "unbound_names": [],
}


def _source_site(source: bytes, node: dict[str, Any]) -> bytes:
    span = _array(node.get("span"), "authored span")
    if len(span) != 2 or any(type(i) is not int for i in span) or not 0 <= span[0] < span[1] <= len(source):
        raise ValueError("invalid Stage 0 source span")
    return source[span[0]:span[1]]


def _constant_table(module: dict[str, Any], source: bytes) -> dict[str, dict[str, Any]]:
    """Recover the unsigned declarations, including the two unused by runtime code."""
    constants: dict[str, dict[str, Any]] = {}
    for declaration in _DECLARATION.finditer(source):
        rep, name, literal = (field.decode("ascii") for field in declaration.groups())
        _require(name not in constants and int(literal) < 1 << (32 if rep == "u32" else 64),
                 "duplicate or out-of-range module constant")
        constants[name] = {"type": rep, "literal": literal, "span": list(declaration.span())}
    _equal(module.get("constants"), constants, "authored module constants")
    return constants


def _check_arm(arm: dict[str, Any], fn: str, slots: list[Any], source: bytes) -> None:
    """Check payload slots and both conversion results, including the masked-off LowByte error."""
    ctor = arm.get("ctor")
    body = _obj(arm.get("body"), "match arm body")
    stmts = _array(body.get("stmts"), "match arm statements")
    _require(arm.get("pattern_kind") == "constructor_pattern" and isinstance(ctor, str)
             and body.get("op") == "seq" and len(stmts) == 1
             and _obj(stmts[0], "match return").get("op") == "ret", "non-executable match arm")
    value = _obj(stmts[0].get("value"), "match return value")
    if fn in _CONVERSIONS:
        rep, name = _CONVERSIONS[fn]
        slot = {"name": name, "type": rep, "slot_kind": "int", "slot": 1}
        _equal(slots[1:], [slot], "conversion payload frame slot")
        if ctor == "Ok":
            _equal(arm.get("bindings"), [slot], "conversion payload binding")
            _require(value.get("op") == "var" and value.get("name") == name, "wrong conversion result")
            pattern = f"Ok({name})"
        else:
            _equal(arm.get("bindings"), [None], "conversion error wildcard")
            _require(ctor == "Err" and value.get("op") == "const_nat" and value.get("literal") == "0",
                     "wrong conversion fallback")
            pattern = "Err(_)"
    else:
        _equal(arm.get("bindings"), [], "slot state bindings")
        pattern = str(ctor)
    _require(_source_site(source, arm).startswith(f"{pattern} => ".encode()), "authored arm constructor mismatch")


def _check_extensions(doc: dict[str, Any], baseline: dict[str, Any], source: bytes) -> dict[str, int]:
    """Compare both lowerings outside the fields made executable by schema 2."""
    module = doc["erased_ir"]
    constants = _constant_table(module, source)
    for field in ("erased_proof_sites", "erased_proof_declarations"):
        _equal(doc[field], baseline[field], f"schema 2 {field}")
    counts = {"constants": len(constants), "uses": 0, "arms": 0, "tests": 0}
    for current, previous in zip(module["functions"], baseline["functions"], strict=True):
        name = current["name"]
        if doc["module"] == _CLIENTS["first_slice"][0]:
            _equal(current, previous, "schema 2 packet instructions")
            continue
        projected = deepcopy(current)
        frame = projected["frame"]
        slots = frame["spill_slots"]
        _require(all(slot["name"] not in constants for slot in slots), "frame shadows a module constant")
        for node in _nodes(frame):
            op = node["op"]
            if "constant" in node:
                key = node.pop("constant")
                _require(op == "const_nat" and isinstance(key, str) and key in constants
                         and _source_site(source, node) == key.encode(), "unbound constant at use site")
                _equal({"type": node.pop("type", None), "literal": node.pop("literal", None)},
                       {k: constants[key][k] for k in ("type", "literal")}, "typed constant use")
                node.update(op="var", name=key, site_id=node["site_id"].replace("#constant:", "#var:"))
                counts["uses"] += 1
            elif op == "pattern_test":
                ctor = node.pop("ctor", None)
                _require(node.get("pattern_kind") == "constructor_pattern" and isinstance(ctor, str)
                         and _source_site(source, node).endswith(f" is {ctor}".encode()), "authored slot test mismatch")
                _equal(node.pop("bindings", None), [], "slot test bindings")
                counts["tests"] += 1
            elif op == "branch_arm":
                _check_arm(node, name, slots, source)
                counts["arms"] += 1
        if name in ("CanTransitionSlot", "SlotStateCode", *_CONVERSIONS):
            match, = frame["body"]["stmts"]
            old, = previous["frame"]["body"]["stmts"]
            _require(match["op"] == old["op"] == "branch_match", "missing state or conversion match")
            for arm, opaque in zip(match["arms"], old["arms"], strict=True):
                _equal(arm["op"], "branch_arm", "constructor arm")
                _equal(opaque["body"]["op"], "nop", "schema 1 opaque arm")
                arm.pop("bindings")
                arm.pop("ctor")
                arm["body"] = opaque["body"]
                arm["site_id"] = opaque["site_id"]
            if name in _CONVERSIONS:
                slots.pop()
            # Added arm instructions shift the enclosing site numbers.
            for new_node, old_node in ((match, old), (frame["body"], previous["frame"]["body"]),
                                       (frame, previous["frame"])):
                new_node["site_id"] = old_node["site_id"]
        _equal(projected, previous, f"{name} schema 1 projection")
    return counts


def _pilot_inputs(review: dict[str, Any], handoff: dict[str, Any], raw: bytes) -> dict[str, str]:
    """Join the native filenames in the authenticated review to this exact Q25ba handoff."""
    files = _obj(review.get("files_sha256"), "pilot file digests")
    _equal([review.get("schema"), review.get("scope"), review.get("git_revision"),
            review.get("manifest_sha256"), review.get("slot_projection_sha256"), files.get("handoff/handoff.json")],
           [1, "holdfast-freehold-pilot-review", handoff["git_revision"], handoff["manifest_sha256"],
            files.get("emitted_slots.v"), _sha(raw)], "native pilot identity")
    expected = {}
    for name in (*_PILOT_CLIENTS.values(), "copy-slots.json", "emitted_slots.v"):
        digest = files.get(name)
        if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
            raise ValueError(f"missing or invalid native pilot digest: {name}")
        expected[name] = digest
    return expected


def _check_pilot(
    expected: object, clients: Mapping[str, str], slots: dict[str, Any], *,
    raw_slots: bytes | None = None, projection: bytes | None = None,
) -> None:
    """Check both retained observations and, on raw replay, the exact projected bytes."""
    encoded = (json.dumps(slots, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    files = {name: clients[client] for client, name in _PILOT_CLIENTS.items()}
    _equal(expected, {**files, "copy-slots.json": _sha(encoded), "emitted_slots.v": slots.get("projection_sha256")},
           "pilot native outputs")
    if raw_slots is not None:
        _require(raw_slots == encoded, "pilot slot report bytes differ")
        _require(projection is not None and _sha(projection) == slots["projection_sha256"],
                 "pilot projected Rocq input differs")


def _projections(revision: str) -> dict[str, tuple[str, str]]:
    if holdfast_handoff_census.requires_packet_execution(revision):
        return {"packet": ("first_slice", _PACKET_PROJECTION), "payload": _PROJECTIONS["payload"],
                "service": ("copy_service", holdfast_native_service.PROJECTION)}
    if holdfast_handoff_census.requires_packet_instance(revision):
        return {**_PROJECTIONS, "service": ("copy_service", holdfast_native_service.PROJECTION)}
    return _PROJECTIONS


def _client_schema(revision: str) -> str:
    if holdfast_handoff_census.requires_packet_verdict(revision):
        return _ROUTE_OBSERVATIONS
    if holdfast_handoff_census.requires_packet_schedule(revision):
        return _WINDOW_OBSERVATIONS
    if holdfast_handoff_census.requires_packet_handoff(revision):
        return _ALLOCATION_OBSERVATIONS
    if holdfast_handoff_census.requires_packet_roundtrip(revision):
        return _OPTIMIZER_OBSERVATIONS
    if holdfast_handoff_census.requires_packet_sentry(revision):
        return _GUARDED_OBSERVATIONS
    if holdfast_handoff_census.requires_packet_execution(revision):
        return _TRACE_OBSERVATIONS
    return _SERVICE_OBSERVATIONS if holdfast_handoff_census.requires_packet_instance(revision) else _CLIENT_OBSERVATIONS


def _embedded_module(raw: bytes, label: bytes, data: bytes, following: bytes) -> None:
    start = b'Definition ' + label + b'_json := String.concat "" [\n'
    chunks = [b'"' + data[i:i + 256].replace(b'"', b'""') + b'"' for i in range(0, len(data), 256)]
    _require(raw.count(start) == 1 and start + b";\n".join(chunks) + b"].\n" + following in raw,
             f"projected frames embed different {label.decode()} Stage 0 bytes")


def _frame_input(raw: bytes, erased: bytes) -> None:
    """Require the exact canonical execution input in the projected frame theorem."""
    _embedded_module(raw, b"client", erased, b"Theorem projected_frames :")


def _erasure_sites(doc: dict[str, Any], source: bytes) -> bytes:
    """Recover the line-based loop annotations of the reviewed runtime functions from source."""
    sites: list[dict[str, object]] = []
    terms: list[str] = []
    for fn in doc["pre_erasure_ir"]["functions"]:
        declaration = _source_site(source, fn)
        name = fn["name"]
        signature = declaration.partition(b"\n")[0]
        _require(re.search(rb" " + re.escape(name.encode("ascii")) + rb"[(<]", signature) is not None,
                 "Stage 0 function span differs from the authored declaration")
        expected: list[dict[str, object]] = []
        base = fn["span"][0]
        for line in declaration.splitlines(keepends=True):
            text = line.strip()
            if text.startswith((b"invariant ", b"decreases ")):
                kind = text.partition(b" ")[0].decode("ascii")
                start = base + line.index(text)
                end = start + len(text)
                site = f"{doc['module']}.{name}@{start}:{end}#ghost_{kind}:g{len(expected) + 1}"
                sites.append({"declaration": name, "kind": kind, "span": [start, end]})
                expected.append({"ghost_kind": kind, "op": "proof_ghost", "rule_family": "sequence",
                                 "site_id": site, "span": [start, end]})
                terms.append(f'Object [("ghost_kind", Text "{kind}"); ("op", Text "proof_ghost"); '
                             f'("rule_family", Text "sequence"); ("site_id", Text "{site}"); '
                             f'("span", Array [Number {start}; Number {end}])]')
            base += len(line)
        _equal([node for node in _nodes(fn) if node["op"] == "proof_ghost"], expected,
               f"{name} authored proof markers")
    _equal(doc["erased_proof_sites"], sites, "Stage 0 ordered erasure sites")
    return "; ".join(terms).encode("ascii")


def _guarded_frame_input(raw: bytes, name: str, doc: dict[str, Any], source: bytes, *, windows: bool = False) -> None:
    """Join both embedded modules and the exact erasure theorem to the checked client."""
    annotated = _canonical(doc["pre_erasure_ir"])
    expected = _COPY_ERASED if windows and name == "copy_service" else _ANNOTATED_CLIENTS[name]
    _equal(_sha(annotated), expected, f"{name} annotated module")
    sites = _erasure_sites(doc, source)
    _embedded_module(raw, b"annotated", annotated, (
        b"Import StageJSON.\nTheorem client_erasure :\n"
        b"  StageErasure.matches annotated_json client_json [" + sites + b"].\n"
    ))


def _service_accesses(
    trial: Mapping[str, Any], sources: Mapping[str, str], *, guarded: bool = False,
) -> dict[str, object]:
    """Compare both extracted service runs to the independent caller and byte histories."""
    result: dict[str, object] = {
        "driver_sha256": sources["tools/toolchain/native_service_driver.ml"],
        "extraction_sha256": _GUARDED_EXTRACTION if guarded else "44f9158f64ae4507b56d30335621b81c53eba7558deea23f2f99798f21b1773a",
        "extracted_ml_sha256": _GUARDED_ML if guarded else "07290dd52c918848038e3eafdf6eddaf755d510a6fcdbd14a8d96c527c1d570c",
        "caller_sha256": {Path(path).name: digest for path, digest in trial["caller_sha256"].items()},
    }
    for label in ("frozen", "controls"):
        row = trial[label]
        result[label] = {"calls": sum(row["counts"].values()), "cases_sha256": row["cases_sha256"],
                         "arena_accesses": row["arena_accesses"], "arena_accesses_sha256": row["arena_accesses_sha256"]}
    return result


def _client_proofs(
    reports: object, sources: Mapping[str, str], clients: Mapping[str, Mapping[str, object]], revision: str,
    *, comparison: Mapping[str, Any] | None = None,
) -> dict[str, object]:
    """Require the exact projected programs, theorem inventories and developer-only verdicts."""
    proofs = _obj(reports, "native client proofs")
    projections = _projections(revision)
    _require(proofs.keys() == projections.keys(), "native client proof inventory mismatch")
    summary: dict[str, object] = {}
    traces = holdfast_handoff_census.requires_packet_execution(revision)
    guarded = holdfast_handoff_census.requires_packet_sentry(revision)
    windows = holdfast_handoff_census.requires_packet_schedule(revision)
    frames = _WINDOW_FRAMES if windows else _GUARDED_FRAME_INPUTS if guarded else _FRAME_INPUTS
    frame_theorems = _GUARDED_FRAME_THEOREMS if guarded else _FRAME_THEOREMS
    for kind, (name, digest) in projections.items():
        expected: dict[str, object] = {
            "scope": f"stage0-schema2-{kind}-replay", "accepted": True, "production_admission": False,
            "source_sha256": sources[f"examples/{name}.hf"], "erased_ir_sha256": clients[name]["erased_ir_sha256"],
            "projection_sha256": digest, "axioms": [],
        }
        if kind == "packet":
            theorems = ["validator_execution", "classifier_agrees", "authored_execution", "destination_bytes",
                        "untouched_frame", "packet_unchanged", "view_authority"]
            expected["functions"] = list(_PACKET_FUNCTIONS)
        elif kind == "service":
            expected["functions"] = list(holdfast_native_service.FUNCTIONS)
            theorems = [name for unit in holdfast_native_service.UNITS.values() for name in unit]
        else:
            theorems = ["copy_loop", "submit_copy", "take_copy", "round_trip", "short_stage", "short_destination"]
            expected.update(function="CopyStagedPrefix", fragments=["Submit payload copy", "Take payload call"])
        if traces and kind in ("packet", "service"):
            if comparison is None:
                raise ValueError("missing independent Stage 0 comparison")
            shifted = windows and name == "copy_service"
            erased = _COPY_ERASED if shifted else _ERASED_CLIENTS[name]
            annotated = _COPY_ERASED if shifted else _ANNOTATED_CLIENTS[name]
            _equal(clients[name]["erased_ir_sha256"], erased, f"{name} frame export")
            if kind == "packet":
                functions = ("WritePacket8", "PrepareSliceHeader", *_PACKET_FUNCTIONS)
                expected["functions"] = list(functions)
                expected["helper_probes"] = {"cases": 4, "theorems": [
                    "PacketHelpers.eight_writes", "PacketHelpers.clear_and_narrow",
                ]}
                memory = comparison["packet_memory"]
                expected["ordered_accesses"] = {
                    "cases": len(memory), "packet_memory_sha256": _sha(_canonical(memory)),
                    "proof_sha256": _GUARDED_PACKET_ACCESSES if guarded else _PACKET_ACCESSES,
                    "theorems": [*_TRACE_THEOREMS, "packet_accesses"],
                }
            else:
                functions = holdfast_native_service.FRAME_FUNCTIONS
                theorems.extend(holdfast_native_service.HISTORY)
                expected["trace_theorems"] = list(_TRACE_THEOREMS)
                expected["ordered_accesses"] = _service_accesses(comparison["copy_trial"], sources, guarded=guarded)
            peaks = comparison["static_frame_bounds"][name]
            _equal(_sha(_canonical(peaks)), _FRAME_TABLES[name], f"{name} static frame maxima")
            expected["frames"] = {"projected_functions": list(functions), "theorems": list(frame_theorems),
                                  "static_frame_bounds": peaks, "proof_sha256": frames[name],
                                  **({"annotated_sha256": annotated} if guarded else {})}
            if guarded:
                summary[f"{kind}_annotated_sha256"] = annotated
                summary[f"{kind}_frame_theorems"] = len(frame_theorems)
            summary[f"{kind}_frame_proof_sha256"] = frames[name]
            summary[f"{kind}_ordered_accesses"] = expected["ordered_accesses"]
        _equal(proofs[kind], {**expected, "theorems": theorems}, f"native {kind} proof")
        summary[f"{kind}_theorems"] = len(theorems)
        summary[f"{kind}_projection_sha256"] = digest
    return summary


def _proof_bounds(reports: object) -> dict[str, Any]:
    proofs = _obj(reports, "native client proofs")
    result = {}
    for kind, name in (("packet", "first_slice"), ("service", "copy_service")):
        proof = _obj(proofs.get(kind), f"native {kind} proof")
        frames = _obj(proof.get("frames"), f"native {kind} frames")
        result[name] = _obj(frames.get("static_frame_bounds"), f"{name} frame bounds")
    return result


def _read_client_proofs(ir_dir: Path, revision: str, *, optimizer: object = None) -> dict[str, object]:
    if holdfast_handoff_census.requires_packet_sentry(revision):
        extraction = (ir_dir / "extract_service.v").read_bytes()
        _equal(_sha(extraction), _GUARDED_EXTRACTION, "guarded service extraction")
    resources = reuse = None
    if holdfast_handoff_census.requires_packet_handoff(revision):
        optimizer = _obj(optimizer, "native optimizer")
        resources = optimizer.get("resources")
        if holdfast_handoff_census.requires_packet_schedule(revision):
            reuse = _obj(optimizer.get("reuse_after_mask_change"), "service reuse")
    proofs = {}
    for kind, (client, digest) in _projections(revision).items():
        projection = (ir_dir / f"emitted_{kind}.v").read_bytes()
        _equal(_sha(projection), digest, f"projected {kind} input")
        if kind == "service":
            holdfast_native_service.verify_projection(projection, (ir_dir / "emitted_slots.v").read_bytes(), reuse=reuse)
        if kind in ("packet", "service") and holdfast_handoff_census.requires_packet_handoff(revision):
            resource = _obj(_obj(resources, "native resources").get(client), f"{client} resources")
            bodies = holdfast_native_registers.definitions(projection)
            terms = holdfast_native_registers.frames(bodies, client, _CLIENTS[client][1])
            registers = _obj(resource.get("registers"), "register assignments")
            holdfast_native_registers.verify(terms, registers)
            budgets = _obj(resource.get("ir_budgets"), "IR budgets")
            if holdfast_handoff_census.requires_packet_verdict(revision):
                holdfast_native_work.verify_routes(terms, registers, budgets, client=client)
            elif kind == "service":
                holdfast_native_work.verify(terms, _obj(budgets.get("0"), "service work"))
        proofs[kind] = _json((ir_dir / f"native-{kind}.json").read_bytes(), kind)
    return proofs


def observe_documents(
    report_raw: bytes, client_raw: Mapping[str, bytes], *, ir_dir: Path, inputs: Mapping[str, Any],
) -> dict[str, object]:
    """Read native-only emitted IR and produce non-reconstructive observations.

    The caller must authenticate the source closure; neither the intermediate
    instructions nor source spans are returned or retained by this projection.
    """
    observations, _ = _read_exports(report_raw, client_raw, ir_dir=ir_dir, inputs=inputs)
    return observations


def _read_exports(
    report_raw: bytes, client_raw: Mapping[str, bytes], *, ir_dir: Path, inputs: Mapping[str, Any],
) -> tuple[dict[str, object], dict[str, dict[str, Any]]]:
    report = _json(report_raw, "Stage 0 report")
    summaries = _obj(report.get("clients"), "report clients")
    _require(set(client_raw) == set(summaries) == set(_CLIENTS), "native client inventory mismatch")
    observed = {}
    call_frames = {}
    programs = {}
    optimizer_inputs = None
    schema2 = holdfast_handoff_census.requires_native_v2(inputs["holdfast_revision"])
    windows = holdfast_handoff_census.requires_packet_schedule(inputs["holdfast_revision"])
    extensions = {}
    extra: dict[str, object] = {}
    for name, raw in client_raw.items():
        summary = _obj(summaries[name], "report client")
        source_sha = summary.get("source_sha256")
        if not isinstance(source_sha, str) or _SHA256.fullmatch(source_sha) is None:
            raise ValueError("client source digest is missing")
        doc = _json(raw, name)
        if schema2:
            path = f"examples/{name}.hf"
            source = (ir_dir / "source" / path).read_bytes()
            _equal(_sha(source), inputs["sources_sha256"][path], f"{name} authored bytes")
            _equal(source_sha, _sha(source), f"{name} qualified source")
            original = (ir_dir / f"{name}-v1-ir.json").read_bytes()
            baseline = _json(original, name)
            _validate_client(name, baseline, summary, source_sha)
            observed[name] = _validate_client(name, doc, summary, source_sha, schema=2)
            if holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
                certificate = (ir_dir / f"{name}-frames.v").read_bytes()
                _frame_input(certificate, _canonical(doc["erased_ir"]))
                guarded = holdfast_handoff_census.requires_packet_sentry(inputs["holdfast_revision"])
                if guarded:
                    _guarded_frame_input(certificate, name, doc, source, windows=windows)
                frame_inputs = _WINDOW_FRAMES if windows else _GUARDED_FRAME_INPUTS if guarded else _FRAME_INPUTS
                _equal(_sha(certificate), frame_inputs[name], f"{name} frame proof")
            if name == "copy_service" and holdfast_handoff_census.requires_packet_roundtrip(inputs["holdfast_revision"]):
                optimizer_inputs = (doc["erased_ir"], source)
            extensions[name] = {"schema1_sha256": _sha(original), **_check_extensions(doc, baseline, source)}
        else:
            observed[name] = _validate_client(name, doc, summary, source_sha)
        functions = doc["erased_ir"]["functions"]
        call_frames[name] = _call_frames(functions)
        programs[name] = {fn["name"]: fn for fn in functions}
    if optimizer_inputs is not None:
        optimizer = _json((ir_dir / "native-opt.json").read_bytes(), "optimizer")
        allocated = holdfast_handoff_census.requires_packet_handoff(inputs["holdfast_revision"])
        extra["optimizer"] = holdfast_native_opt.observe(
            optimizer, *optimizer_inputs, allocations=programs if allocated else None, windows=windows,
            routes=holdfast_handoff_census.requires_packet_verdict(inputs["holdfast_revision"]),
        )
    schema = _V2_OBSERVATIONS if schema2 else _OBSERVATION_SCHEMA
    if schema2:
        extra["schema2"] = extensions
    digests = {name: _sha(raw) for name, raw in client_raw.items()}
    if holdfast_handoff_census.requires_slots(inputs["holdfast_revision"]):
        schema = _SLOT_OBSERVATIONS
        slot_bytes = (ir_dir / "native-slots.json").read_bytes()
        slot_report = _json(slot_bytes, "slot replay")
        if holdfast_handoff_census.requires_packet_decision(inputs["holdfast_revision"]):
            _check_pilot(inputs["pilot_native_sha256"], digests, slot_report, raw_slots=slot_bytes,
                         projection=(ir_dir / "emitted_slots.v").read_bytes())
        extra["slot_replay"] = slot_report
    if holdfast_handoff_census.requires_rejections(inputs["holdfast_revision"]):
        schema = _client_schema(inputs["holdfast_revision"])
        extra["client_proofs"] = _read_client_proofs(ir_dir, inputs["holdfast_revision"], optimizer=extra.get("optimizer"))
    return ({"schema": schema, "report_sha256": _sha(report_raw), **extra,
             "client_ir_sha256": digests,
             "clients": observed, "call_frames": call_frames, "proof_replayed": False,
             "source_interpretation_checked": False}, programs)


def _natural(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{label}: expected a nonnegative integer")
    return value


def _observed_counts(census: object) -> dict[str, int]:
    doc = _obj(census, "observed census")
    _equal(doc.get("closed_families"), list(_FAMILIES), "observed rule inventory")
    _equal(doc.get("unknown_sites"), [], "observed unknown sites")
    counts = _obj(doc.get("family_counts"), "observed family counts")
    _require(set(counts) == set(_FAMILIES), "observed family inventory mismatch")
    result = {key: _natural(value, "observed family count") for key, value in counts.items()}
    _equal(doc.get("total_nodes"), sum(result.values()), "observed node total")
    return result


def _schema2_summary(name: str, original: dict[str, Any], *, windows: bool = False) -> dict[str, Any]:
    """Restrict the changes from the qualified schema 1 summary to the reviewed pair of exports."""
    expected = deepcopy(original)
    proof = _obj(expected.get("proof_erasure"), "schema 1 proof erasure")
    if name == "first_slice":
        _equal(proof.get("erased_ir_sha256"), "53ee379830292325dff9b2501e20593961ac75e697ef64a2bdf693065f3c11d6",
               "schema 1 packet digest")
        proof["erased_ir_sha256"] = "59c5a7dbbdad537f9630a554c459f4d0d2368bf788b6aaee7812f6bd4753283e"
    else:
        previous = ("32a3f3dd294d58970e4bbab37f5adffab3b5b3f76646912b97cf2a282c114433" if windows else
                    "7f2e83bcd765fcb47bac727c9048e5337bce21562bef0a999a8e5c450c8ab7f4")
        _equal(proof.get("erased_ir_sha256"), previous, "schema 1 copy digest")
        proof["erased_ir_sha256"] = _COPY_ERASED if windows else _ERASED_CLIENTS[name]
        for key in ("census", "pre_erasure_census"):
            census = _obj(expected.get(key), key)
            counts = _observed_counts(census)
            # Six successor tests and the live-reader condition. Each arm
            # replaces one opaque nop with a sequence containing a return.
            counts["branch"] += 7
            counts["value"] += 35
            census.update(family_counts=counts, total_nodes=sum(counts.values()))
        check = _obj(expected.get("purecap_frame_check"), "schema 1 frame check")
        check["total_int_slots"] = _natural(check.get("total_int_slots"), "integer slots") + len(_CONVERSIONS)
    return expected


def _check_schema2_observations(extensions: object, digests: dict[str, Any], *, pilot: bool, windows: bool = False) -> None:
    """Bind the two reviewed raw export pairs even when only the observations are available."""
    copy_v1 = ("1fe296a68b09b4881bd906dd3bb5e4b93b12fd1c82c75ce3c90293145e70d826" if windows else
               "65e0824935953ca4967f38d58805726607228efacbb8daafc425920dcbb65f65")
    copy_v2 = ("a19e47b799c6d4fa5eaa64a1a54d4182c0528d2adfb19a48c40665398b37eb91" if windows else
               "27dd1317c5a8611d4c8115613ce790b56fb483516db6b438afb5f526ef253f16")
    _equal(extensions, {
        "first_slice": {"constants": 0, "uses": 0, "tests": 0, "arms": 0,
                        "schema1_sha256": "af0eb1b429c0628282f8554e5d2ca7cc17bce2736e40522f2da0ccd0ac9af2c1"},
        "copy_service": {"constants": 14, "uses": 31, "tests": 11, "arms": 16,
                         "schema1_sha256": copy_v1},
    }, "schema 2 source and arm inventory")
    # The pilot emits sorted, indented JSON. Earlier receipts bound compact
    # JSON for the same exports. Schema 1 still uses the original encoding.
    _equal(digests, {
        "first_slice": "54e608fe8020be60d6fd4f4ab2c2fe9014a0646507e695ae2e3ba83676546ead",
        "copy_service": copy_v2,
    } if pilot else {
        "first_slice": "e14336e6391d2897a89744d186b51e450bdf5e8c22311b59e0a5d95b5ecb8686",
        "copy_service": "fbfa9310a11ea9091714efbb6cc03436c2514ca807a74a43ac4846c8e506a662",
    }, "schema 2 client digests")


def _validate_observed_client(
    name: str, observed: object, summary: object, source_sha: str, *, schema2: bool = False,
    windows: bool = False,
) -> dict[str, object]:
    expected = _schema2_summary(name, _obj(summary, "qualified client"), windows=windows) if schema2 else summary
    _equal(expected, observed, f"{name} report summary")
    doc = _obj(observed, "observed client")
    module, functions = _CLIENTS[name]
    _equal(doc.get("source_path"), f"examples/{name}.hf", f"{name} source path")
    _equal(doc.get("source_sha256"), source_sha, f"{name} source identity")
    _equal(doc.get("module"), module, f"{name} module")
    _equal(doc.get("function_names"), list(functions), f"{name} function inventory")
    _equal(doc.get("function_count"), len(functions), f"{name} function count")
    pre = _observed_counts(doc.get("pre_erasure_census"))
    post = _observed_counts(doc.get("census"))
    erasure = _obj(doc.get("proof_erasure"), "observed erasure")
    ghost = _natural(erasure.get("ghost_nodes_removed"), "ghost nodes")
    digest = erasure.get("erased_ir_sha256")
    _require(erasure.get("byte_identical") is True and isinstance(digest, str)
             and _SHA256.fullmatch(digest) is not None, "observed erasure identity is missing")
    _equal(doc.get("erased_proof_site_count"), ghost, "ghost site count")
    _natural(doc.get("erased_proof_declaration_count"), "erased proof declaration count")
    _equal(pre, post | {"sequence": post["sequence"] + ghost}, "observed erasure census")
    _equal(post["frame"], len(functions), "observed frame census")
    frame = _obj(doc.get("purecap_frame_check"), "observed frame check")
    _require(frame.get("passed") is True, "observed frame check did not pass")
    _equal(frame.get("functions_checked"), len(functions), "observed frame function count")
    for key in ("dynamic_allocation_sites", "integer_capability_spill_sites"):
        _equal(frame.get(key), [], f"observed frame {key}")
    for key in ("total_cap_slots", "total_int_slots"):
        _natural(frame.get(key), f"observed frame {key}")
    return {"functions": len(functions), "runtime_nodes": sum(post.values()),
            "erased_ghost_nodes": ghost, "erased_ir_sha256": digest}


def _observed_call_frames(name: str, value: object, observed: dict[str, Any]) -> dict[str, int]:
    frames = _obj(value, "observed call frames")
    _, names = _CLIENTS[name]
    _require(set(frames) == set(names), "observed call frame function inventory mismatch")
    slots = {"cap": 0, "int": 0}
    modes = ("byval", "in", "ref")
    signatures: dict[str, dict[str, int]] = {}
    for fn, raw in frames.items():
        frame = _obj(raw, "observed call frame")
        _require(set(frame) == {"parameters", "callees", "argument_modes"}, "observed call frame shape mismatch")
        signature = dict.fromkeys(modes, 0)
        for slot in _array(frame["parameters"], "observed parameter slots"):
            param = _obj(slot, "observed parameter slot")
            kind, mode = param.get("slot_kind"), param.get("mode")
            if (set(param) != {"slot_kind", "mode"} or not isinstance(kind, str) or kind not in slots
                    or not isinstance(mode, str) or mode not in modes):
                raise ValueError("invalid observed parameter slot")
            slots[kind] += 1
            signature[mode] += 1
        signatures[fn] = signature
    calls = borrows = 0
    for frame in frames.values():
        arguments = dict.fromkeys(modes, 0)
        for callee, count in _obj(frame["callees"], "observed callees").items():
            _require(callee in signatures and _natural(count, "observed static call sites") > 0,
                     "invalid observed static call edge")
            calls += count
            for mode in modes:
                arguments[mode] += count * signatures[callee][mode]
        _equal(frame["argument_modes"], arguments, "observed static call argument modes")
        borrows += arguments["in"] + arguments["ref"]
    _equal(calls, observed["census"]["family_counts"]["call"], "observed static call census")
    _require(all(slots[kind] <= observed["purecap_frame_check"][f"total_{kind}_slots"] for kind in slots),
             "observed parameters exceed frame slots")
    _require(borrows <= observed["census"]["family_counts"]["capability"], "observed borrows exceed capability census")
    _call_order({name: set(frame["callees"]) for name, frame in frames.items()})
    return {"static_calls": calls, "borrowed_arguments": borrows, "parameter_slots": sum(slots.values())}


def active_inputs(root: Path) -> dict[str, Any]:
    """Authenticate the live Q25dd producer and its exact source and target identities."""
    inputs, _, _ = _active_bundle(root)
    return inputs


def _active_bundle(root: Path) -> tuple[dict[str, Any], Path, dict[str, Any]]:
    pin = _json((root / holdfast_pin.PIN_FILE).read_bytes(), "HoldFast pin")
    revision = pin.get("revision")
    _require(pin.get("schema") == holdfast_pin.SCHEMA and isinstance(revision, str)
             and _REVISION.fullmatch(revision) is not None, "invalid active HoldFast pin")
    evidence = (root / holdfast_pin.EVIDENCE_REL).resolve()
    q25ba_entry = _obj(_obj(pin.get("replays"), "replays").get("q25ba"), "Q25ba pin")
    qpath, qsha = q25ba_entry.get("path"), q25ba_entry.get("sha256")
    _require(isinstance(qpath, str) and isinstance(qsha, str), "invalid active Q25ba bundle identity")
    qmanifest = (evidence / cast(str, qpath)).resolve()
    _require(qmanifest.is_relative_to(evidence), "Q25ba manifest escapes evidence root")
    qfiles = _manifest(qmanifest, cast(str, qsha))
    raw_handoff = _member(qmanifest, qfiles, "verifiedos-handoff.json.gz", compressed=True)
    handoff = _json(raw_handoff, "handoff")
    receipt = _json(_member(qmanifest, qfiles, "handoff-verify.json"), "handoff verification")
    handoff_digest = _sha(_canonical({k: v for k, v in handoff.items() if k != "manifest_sha256"}))
    _require(handoff.get("manifest_sha256") == handoff_digest
             and receipt.get("manifest_sha256") == handoff_digest
             and handoff.get("git_revision") == revision and receipt.get("git_revision") == revision
             and receipt.get("status") == "matched"
             and handoff.get("run_live_checks") is True and handoff.get("replay_rocq") is True
             and all(handoff.get(flag) is False and receipt.get(flag) is False for flag in _NON_ACCEPTANCE),
             "active Q25ba handoff is not the exact checked development producer")
    project = holdfast_handoff_census.handoff_project(str(revision))
    for item in (handoff, receipt):
        _equal(item.get("schema"), 1, "handoff schema")
        _equal(item.get("scope"), f"holdfast-{project}-handoff-v1", "handoff scope")
    claimed = _obj(handoff.get("deployed_claims"), "handoff deployed claims")
    expected_claims = {item: dict.fromkeys(names, False) for item, names in _DEPLOYED_CLAIMS.items()}
    _equal(receipt.get("deployed_claims"), expected_claims, "receipt deployed claims")
    _require(set(claimed) == set(expected_claims), "handoff deployed claim inventory mismatch")
    for item, expected in expected_claims.items():
        fields = _obj(claimed[item], "handoff deployed claim item")
        _equal({k: v for k, v in fields.items() if k != "descriptions"}, expected, "handoff deployed claims")
    closure = _obj(handoff.get("source_closure"), "handoff source closure")
    producers = _obj(handoff.get("local_producers"), "handoff producers")
    _equal(receipt.get("source_closure_count"), len(closure), "handoff source closure count")
    _equal(receipt.get("local_producer_count"), len(producers), "handoff producer count")
    native = _obj(producers.get("Q25dd"), "Q25dd producer")
    live = _obj(native.get("live_check"), "Q25dd live check")
    _require(native.get("item") == "Q25dd" and native.get("present") is True
             and native.get("module_path") == _SOURCE_PRODUCER
             and native.get("local_status") == "local-qualified-pending-external"
             and live.get("ran") is True and live.get("accepted") is True,
             "Q25dd live producer check is missing")
    sources = {path: closure.get(path) for path in _SOURCE_PATHS}
    if holdfast_handoff_census.requires_native_v2(str(revision)):
        for path, expected in holdfast_native_copy.CALLER_SHA256.items():
            _equal(closure.get(path), expected, f"Q25dd frozen caller {path}")
            sources[path] = expected
        expected_sources = holdfast_handoff_census.NATIVE_V2_SOURCES
        if holdfast_handoff_census.requires_slots(str(revision)):
            paths = ["tools/rocq/native_stage0_ir.v", "tools/rocq/native_slot_check.v",
                     "tools/toolchain/native_slot_replay.py"]
            expected_sources = holdfast_handoff_census.SLOT_SOURCES
            if holdfast_handoff_census.requires_packet_decision(str(revision)):
                expected_sources = holdfast_handoff_census.DECISION_SOURCES
                paths.append("tools/rocq/copy_service_laws.v")
            if holdfast_handoff_census.requires_rejections(str(revision)):
                expected_sources = (holdfast_handoff_census.PACKET_SUCCESS_SOURCES
                                    if holdfast_handoff_census.requires_packet_success(str(revision))
                                    else holdfast_handoff_census.REJECTION_SOURCES)
                paths.extend(("tools/rocq/packet_span_layout.v", "tools/rocq/packet_authored_core.v"))
                for kind in _projections(str(revision)):
                    paths.extend((f"tools/rocq/native_{kind}.v", f"tools/toolchain/native_{kind}_replay.py"))
                if holdfast_handoff_census.requires_packet_instance(str(revision)):
                    expected_sources = holdfast_handoff_census.PACKET_INSTANCE_SOURCES
                    paths.extend(f"tools/rocq/{unit}.v" for unit in holdfast_native_service.UNITS if unit != "native_service")
                    paths.extend(("tools/toolchain/cli/holdfast_parser.py", "tools/toolchain/solver_ledger.py"))
                if holdfast_handoff_census.requires_packet_execution(str(revision)):
                    expected_sources = holdfast_handoff_census.PACKET_EXECUTION_SOURCES
                    paths.extend(_TRACE_SOURCES)
                if holdfast_handoff_census.requires_packet_sentry(str(revision)):
                    expected_sources = holdfast_handoff_census.SENTRY_SOURCES
                    paths.extend(f"tools/rocq/native_stage0_{unit}.v" for unit in ("guard", "entry", "depth", "erasure"))
                if holdfast_handoff_census.requires_packet_roundtrip(str(revision)):
                    expected_sources = holdfast_handoff_census.ROUNDTRIP_SOURCES
                    paths.extend(holdfast_native_opt.SOURCES)
                if holdfast_handoff_census.requires_packet_handoff(str(revision)):
                    expected_sources = holdfast_handoff_census.HANDOFF_SOURCES
                    paths.extend(holdfast_native_opt.ALLOCATION_SOURCES)
                if holdfast_handoff_census.requires_packet_schedule(str(revision)):
                    expected_sources = holdfast_handoff_census.SCHEDULE_SOURCES
                    paths.extend(holdfast_native_opt.WINDOW_SOURCES)
                if holdfast_handoff_census.requires_packet_verdict(str(revision)):
                    expected_sources = holdfast_handoff_census.VERDICT_SOURCES
                    paths.extend(holdfast_native_opt.ROUTE_SOURCES)
            for path in paths:
                _equal(closure.get(path), expected_sources[path], f"native proof source {path}")
                sources[path] = expected_sources[path]
        _equal(sources[_SOURCE_PRODUCER], expected_sources[_SOURCE_PRODUCER], "Q25dd schema 2 producer")
    _require(all(isinstance(sha, str) and _SHA256.fullmatch(sha) is not None for sha in sources.values())
             and native.get("module_sha256") == sources[_SOURCE_PRODUCER], "Q25dd source closure mismatch")
    target = {path: _sha((root / path).read_bytes()) for path in _TARGET_PATHS}
    profile = _obj(_obj(handoff.get(f"{project}_tools"), "handoff tools").get("profile"), "handoff profile")
    _equal(profile.get("sha256"), target["model/config/verifiedos.json"], "handoff configuration")
    inputs: dict[str, Any] = {
        "holdfast_revision": revision, "holdfast_handoff_sha256": handoff_digest,
        "q25ba_manifest_sha256": qsha, "sources_sha256": sources, "reviewed_verifiedos_inputs_sha256": target,
    }
    if holdfast_handoff_census.requires_packet_decision(str(revision)):
        review = _json(_member(qmanifest, qfiles, "pilot-review.json"), "pilot review")
        inputs["pilot_native_sha256"] = _pilot_inputs(review, handoff, raw_handoff)
    return inputs, qmanifest, qfiles


def _span_authority(functions: Mapping[str, dict[str, Any]]) -> dict[str, int]:
    """Check lexical write authority and loan annotations on every emitted path."""
    counts: dict[str, int] = dict.fromkeys(_AUTHORITY_FAMILIES, 0)
    counts["derived_spans"] = 0
    for fn in functions.values():
        _check_span_frame(fn, counts)
    return counts


def _check_span_frame(fn: dict[str, Any], counts: dict[str, int]) -> None:
    frame = fn["frame"]
    slots = {slot["name"]: slot for slot in frame["spill_slots"]}
    spans = {name for name, slot in slots.items() if slot["slot_kind"] == "cap"}
    modes = {p["name"]: p["mode"] for p in fn["parameters"]}
    parameters = {name: mode == "ref" for name, mode in modes.items() if name in spans}
    _require(all(modes[name] in ("in", "ref") for name in parameters), "span lacks a borrow mode")
    bound = set(parameters)

    def visit(value: object, scope: dict[str, bool]) -> None:
        if isinstance(value, list):
            for item in value:
                visit(item, scope)
            return
        if not isinstance(value, dict):
            return
        node = cast(dict[str, Any], value)
        op = node.get("op")
        family = node.get("rule_family")
        if isinstance(family, str) and family in _AUTHORITY_FAMILIES:
            counts[family] += 1
        if op == "seq":
            # Bindings belong to this sequence only. Each move is immediately
            # followed by its tag-preserving spill in the selected lowering.
            local = scope.copy()
            pending: tuple[str, int] | None = None
            for raw in _array(node.get("stmts"), "span scope"):
                stmt = _obj(raw, "span statement")
                if pending is not None:
                    _require(stmt.get("op") == "cap_spill" and (stmt.get("src"), stmt.get("slot")) == pending,
                             "span move lacks its matching spill")
                    counts["capability"] += 1
                    pending = None
                elif stmt.get("op") == "cap_move":
                    name = stmt.get("dst")
                    if not isinstance(name, str) or name not in spans or name in bound:
                        raise ValueError("unknown or rebound span slot")
                    visit(stmt.get("expr"), local)
                    local[name] = writable(stmt.get("expr"), local)
                    bound.add(name)
                    counts["capability"] += 1
                    counts["derived_spans"] += 1
                    pending = (name, _natural(stmt.get("slot"), "span move slot"))
                else:
                    visit(stmt, local)
            _require(pending is None, "span move lacks its matching spill")
            return
        if op in ("cap_move", "cap_spill"):
            raise ValueError("unpaired span move or spill")
        if op == "frame":
            _require(node.get("loan_disciplined") is True, "missing frame loan discipline")
        elif op in ("branch", "branch_match", "pattern_test", "short_circuit_branch"):
            _require(node.get("loans_balanced") is True and node.get("all_exits_restore_loans") is True,
                     "missing branch loan restoration")
        elif op in ("ret", "fail_exit", "branch_arm"):
            _require(node.get("loans_restored") is True, "missing exit loan restoration")
            if op == "fail_exit":
                _equal(node.get("pending_loans"), [], "failure exit pending loans")
        elif op == "var" and node.get("name") in spans:
            _require(node["name"] in scope, "span outside its defining scope")
        elif op in ("cap_narrow", "cap_attenuate"):
            writable(node, scope)
        elif op == "cap_borrow":
            expr = _obj(node.get("expr"), "borrow source")
            _require(node.get("mode") in ("in", "ref"), "invalid borrow mode")
            if expr.get("op") != "var" or expr.get("name") in spans:
                allowed = writable(expr, scope)
                _require(node["mode"] != "ref" or allowed, "mutable reborrow of read-only span")
            else:
                _require(expr.get("name") in slots, "borrow without a frame slot")
        elif op in ("mem_write", "mem_copyprefix", "mem_fill"):
            _require(writable(node.get("cap"), scope), "write through read-only span")
        elif op == "place_write":
            place = node.get("place")
            _require(isinstance(place, str), "missing write destination")
            root = cast(str, place).partition(".")[0]
            _require(root in slots and root not in spans and modes.get(root, "ref") == "ref",
                     "invalid direct write to borrowed slot")
        for child in node.values():
            visit(child, scope)

    def writable(value: object, scope: dict[str, bool]) -> bool:
        node = _obj(value, "span expression")
        op = node.get("op")
        if op == "var":
            name = node.get("name")
            _require(isinstance(name, str) and name in scope, "span outside its defining scope")
            return scope[cast(str, name)]
        if op == "cap_narrow":
            _require(node.get("bounds_checked") is True and node.get("widens_bounds") is False
                     and len(_array(node.get("args"), "slice arguments")) == 2, "unchecked span narrowing")
            return writable(node.get("cap"), scope)
        if op == "cap_attenuate":
            _require(node.get("keep_read") is True and node.get("keep_write") is False
                     and node.get("raises_perms") is False, "invalid span attenuation")
            writable(node.get("cap"), scope)
            return False
        raise ValueError("unsupported span derivation")

    visit(frame, parameters)
    _require(bound == spans, "unbound span slot")


def _authority_inventory(observations: Mapping[str, Any]) -> dict[str, dict[str, int]]:
    """Derive coverage from the separate operation census and frame signatures."""
    result: dict[str, dict[str, int]] = {}
    for name, client in _obj(observations.get("clients"), "authority clients").items():
        families = _observed_counts(client["census"])
        slots = _natural(client["purecap_frame_check"]["total_cap_slots"], "span slot count")
        parameters = sum(p["slot_kind"] == "cap" for frame in observations["call_frames"][name].values()
                         for p in frame["parameters"])
        _require(parameters <= slots, "more span parameters than capability slots")
        result[name] = {key: families[key] for key in _AUTHORITY_FAMILIES} | {"derived_spans": slots - parameters}
    return result


def _copy_gaps(functions: dict[str, Any]) -> dict[str, object]:
    """Locate where the erased export lacks values needed for interpretation."""
    missing: set[str] = set()
    empty_arms: set[str] = set()
    missing_patterns: set[str] = set()
    for name, fn in functions.items():
        slots = {slot["name"] for slot in fn["frame"]["spill_slots"]}
        for node in _nodes(fn["frame"]["body"]):
            op = node["op"]
            if op == "var" and node["name"] not in slots | {"u8", "u32", "usize"}:
                missing.add(node["name"])
            if op in ("pattern_test", "branch_arm") and node.get("pattern_kind") == "constructor_pattern":
                if "ctor" not in node:
                    missing_patterns.add(name)
                if op == "branch_arm" and node["body"]["op"] == "nop":
                    empty_arms.add(name)
    return {"unbound_names": sorted(missing), "missing_constructor_patterns": sorted(missing_patterns),
            "empty_match_bodies": sorted(empty_arms)}


def _packet_inputs(
    inputs: dict[str, Any], qmanifest: Path, qfiles: dict[str, Any],
) -> tuple[str, list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    from vos.holdfast_q25ba import EXPECTED_ENTRY_MISMATCHES

    raw = _member(qmanifest, qfiles, "qualification.json.gz", compressed=True)
    qualification = _json(raw, "Q25ba qualification")
    _require(qualification.get("producer_revision") == inputs["holdfast_revision"]
             and qualification.get("source_sha256") == inputs["sources_sha256"]["examples/first_slice.hf"]
             and qualification.get("scope") == "holdfast-first-slice-qualification"
             and qualification.get("accepted") is True and qualification.get("production_admission") is False,
             "Stage 0 packet comparison lacks the corresponding Q25ba development qualification")
    runs = _obj(qualification.get("target_entry_observations"), "packet entry observations")
    packet = _obj(runs.get("first_slice"), "first-slice observations")
    _require(packet.get("scope") == "compiled-development-scalar-descriptor", "packet comparison scope differs")
    calls = [_obj(call, "packet call") for call in _array(packet.get("calls"), "packet calls")]
    _equal([call.get("case") for call in calls], holdfast_native_execution.PACKET_CASES, "packet call inventory")
    _require(all(call.get("mismatches") == [] for call in calls), "packet qualification contains mismatches")
    controls = {}
    for name, case in _PACKET_CONTROLS:
        control = _obj(runs.get(name), name)
        _equal(control.get("scope"), packet["scope"], f"{name} scope")
        changed = [_obj(call, name) for call in _array(control.get("calls"), name)]
        _require(0 < len(changed) <= len(calls) and changed[-1].get("case") == case, f"{name} case mismatch")
        for observed, reference in zip(changed, calls[:len(changed)], strict=True):
            for key in ("case", "input", "before"):
                _equal(observed.get(key), reference.get(key), f"{name} {key}")
        _require(all(call.get("mismatches") == [] for call in changed[:-1]), f"{name} unexpected earlier mismatch")
        _equal(changed[-1].get("mismatches"), [EXPECTED_ENTRY_MISMATCHES[name]], f"{name} mismatch inventory")
        controls[name] = changed
    return _sha(raw), calls, controls


def _packet_equations(
    raw: bytes, calls: list[dict[str, Any]], memory: Mapping[str, list[holdfast_native_execution.ByteEvent]],
) -> None:
    """Compare every proof equation to the qualified caller bytes and the ordered IR log."""
    rows = [line for line in raw.decode("ascii").splitlines() if line.startswith("  run_packet ")]
    for call, row in zip(calls, rows, strict=True):
        data = bytes.fromhex(call["input"])
        before = bytes.fromhex(call["before"])
        src = 68 if call["case"] == "overlap" else 128
        arena = bytearray(136)
        arena[64:64 + len(before)] = before
        arena[src:src + len(data)] = data
        prefix = f"  run_packet [{'; '.join(map(str, arena))}] {len(before)} {src} {len(data)} = Some ["
        log = "; ".join(f"{'Read' if op == 'R' else 'Write'} {offset} {byte}" for op, offset, byte in memory[call["case"]])
        _require(row.removesuffix(" /\\").removesuffix(".") == prefix + log + "]",
                 f"packet proof equation differs for {call['case']}")


def _execute(
    programs: dict[str, dict[str, Any]], inputs: dict[str, Any], qmanifest: Path, qfiles: dict[str, Any], ir_dir: Path,
) -> dict[str, object]:
    from vos.holdfast_q25ba import EXPECTED_ENTRY_MISMATCHES

    digest, calls, controls = _packet_inputs(inputs, qmanifest, qfiles)
    try:
        memory = holdfast_native_execution.packet_checks(programs["first_slice"], calls)
        if holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
            proof = (ir_dir / "observed_packet.v").read_bytes()
            guarded = holdfast_handoff_census.requires_packet_sentry(inputs["holdfast_revision"])
            _equal(_sha(proof), _GUARDED_PACKET_ACCESSES if guarded else _PACKET_ACCESSES, "packet access proof")
            _packet_equations(proof, calls, memory)
        detected = {}
        for name, case in _PACKET_CONTROLS:
            holdfast_native_execution.packet_control(
                programs["first_slice"], calls, controls[name], case, EXPECTED_ENTRY_MISMATCHES[name],
            )
            detected[name] = EXPECTED_ENTRY_MISMATCHES[name]
        boundaries: dict[str, object] = {}
        if holdfast_handoff_census.requires_packet_schedule(inputs["holdfast_revision"]):
            boundaries["packet_stream"] = holdfast_stream.exercise(programs["first_slice"])
        if inputs["holdfast_revision"] not in _PRE_BOUNDARY_EXECUTION:
            boundaries["packet_boundary_cases"] = holdfast_native_execution.packet_boundary_checks(programs["first_slice"])
            service = programs["copy_service"]
            schema2 = holdfast_handoff_census.requires_native_v2(inputs["holdfast_revision"])
            boundaries["copy_entry_authority"] = holdfast_native_execution.copy_entry_checks(service, schema2=schema2)
            if schema2:
                _equal(_copy_gaps(service), _NO_GAPS, "schema 2 copy interpretation gaps")
                boundaries["copy_transitions"] = holdfast_native_execution.copy_transition_checks(service)
                boundaries["copy_trial"] = holdfast_native_copy.copy_trial(service)
                if holdfast_handoff_census.requires_slots(inputs["holdfast_revision"]):
                    boundaries["copy_slots"] = holdfast_native_slots.exercise(
                        service, records=holdfast_handoff_census.requires_packet_decision(inputs["holdfast_revision"]),
                    )
                if holdfast_handoff_census.requires_packet_instance(inputs["holdfast_revision"]):
                    boundaries["copy_service"] = holdfast_native_copy.service_checks(
                        service, interleaved=holdfast_handoff_census.requires_packet_verdict(inputs["holdfast_revision"]),
                    )
                if holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
                    boundaries["client_histories"] = holdfast_native_history.exercise(programs)
                if holdfast_handoff_census.requires_packet_sentry(inputs["holdfast_revision"]):
                    boundaries["guard_controls"] = holdfast_native_history.guard_controls(programs)
        if holdfast_handoff_census.requires_representation(inputs["holdfast_revision"]):
            boundaries["packet_memory"] = memory
        return {**boundaries, "qualification_sha256": digest, "matched_packet_calls": list(memory),
                "detected_packet_controls": detected,
                "static_frame_bounds": {name: _frame_bounds(program) for name, program in programs.items()},
                "copy_cases": holdfast_native_execution.copy_checks(programs["copy_service"]),
                "copy_guard_refusals": holdfast_native_execution.copy_guard_checks(programs["copy_service"]),
                "copy_interpretation_gaps": _copy_gaps(programs["copy_service"]),
                "full_interpretation_checked": False}
    except (KeyError, TypeError, IndexError, RecursionError) as err:
        raise ValueError(f"malformed Stage 0 execution input: {err}") from err


def _reviewed_target(revision: str, target: dict[str, str], recorded: dict[str, Any]) -> dict[str, str]:
    """Accept only the reviewed historical edits for these specific producers."""
    historical = _RETAINED_PROFILES.get(revision)
    if (historical is not None and recorded.get(_ISA_PROFILE) == historical
            and target[_ISA_PROFILE] in _PROFILE_EDITIONS[_PROFILE_EDITIONS.index(historical) + 1:]):
        target = {**target, _ISA_PROFILE: historical}
    if (revision in _PRE_CHERIASM_REVISIONS and recorded.get(_ABI) == _PRE_CHERIASM_ABI
            and target[_ABI] == _CHERIASM_ABI):
        target = {**target, _ABI: _PRE_CHERIASM_ABI}
    return target


def verify_active(
    root: Path, manifest_path: Path, expected_manifest_sha256: str, *, ir_dir: Path | None = None,
) -> dict[str, object]:
    """Check the native bundle against the exact-pin live handoff and optionally the raw IR exports."""
    inputs, qmanifest, qfiles = _active_bundle(root)
    manifest_path = root / manifest_path if not manifest_path.is_absolute() else manifest_path
    files = _manifest(manifest_path, expected_manifest_sha256)
    _require(set(files) == {"input-bindings.json", "native-stage0-ir.json", "native-observations.json"},
             "native bundle member inventory mismatch")
    bindings = _json(_member(manifest_path, files, "input-bindings.json"), "native input bindings")
    report_raw = _member(manifest_path, files, "native-stage0-ir.json")
    report = _json(report_raw, "native report")
    observed_raw = _member(manifest_path, files, "native-observations.json")
    observations = _json(observed_raw, "native observations")
    legacy = observations.get("schema") == _LEGACY_OBSERVATION_SCHEMA and inputs["holdfast_revision"] in _LEGACY_REVISIONS
    schema2 = holdfast_handoff_census.requires_native_v2(inputs["holdfast_revision"])
    expected_schema = _V2_OBSERVATIONS if schema2 else _OBSERVATION_SCHEMA
    slots = holdfast_handoff_census.requires_slots(inputs["holdfast_revision"])
    if slots:
        expected_schema = _SLOT_OBSERVATIONS
    client_proofs = holdfast_handoff_census.requires_rejections(inputs["holdfast_revision"])
    service = holdfast_handoff_census.requires_packet_instance(inputs["holdfast_revision"])
    if client_proofs:
        expected_schema = _client_schema(inputs["holdfast_revision"])
    _equal(observations.get("schema"), _LEGACY_OBSERVATION_SCHEMA if legacy else expected_schema, "native observation schema")
    fields = {"schema", "report_sha256", "client_ir_sha256", "clients", "proof_replayed", "source_interpretation_checked"}
    if schema2:
        fields.add("schema2")
    if slots:
        fields.add("slot_replay")
    if client_proofs:
        fields.add("client_proofs")
    routes = expected_schema == _ROUTE_OBSERVATIONS
    windows = routes or expected_schema == _WINDOW_OBSERVATIONS
    if windows or expected_schema in (_OPTIMIZER_OBSERVATIONS, _ALLOCATION_OBSERVATIONS):
        fields.add("optimizer")
    _require(set(observations) == (fields if legacy else fields | {"call_frames"}), "native observation inventory mismatch")
    _equal(observations.get("report_sha256"), _sha(report_raw), "observations report binding")
    _require(observations.get("proof_replayed") is False and observations.get("source_interpretation_checked") is False,
             "native observations cannot claim proof replay or source interpretation")
    ir_digests = _obj(observations.get("client_ir_sha256"), "native observations IR digests")
    _require(set(ir_digests) == set(_CLIENTS)
             and all(isinstance(value, str) and _SHA256.fullmatch(value) is not None for value in ir_digests.values()),
             "native observations lack exact IR digests")
    recorded = _obj(bindings.get("reviewed_verifiedos_inputs_sha256"), "native target bindings")
    target = _reviewed_target(inputs["holdfast_revision"], inputs["reviewed_verifiedos_inputs_sha256"], recorded)
    _equal(bindings, {**inputs, "reviewed_verifiedos_inputs_sha256": target, "report_sha256": _sha(report_raw),
                      "client_ir_sha256": ir_digests, "observations_sha256": _sha(observed_raw)},
           "native source/target/receipt binding")
    _equal(report.get("schema"), 1, "native report schema")
    _require(set(report) == {
        "accepted", "axioms", "clients", "interim_compiler_retired", "item", "negative_controls",
        "open_prerequisites", "production_admission", "rocq_verified", "rule_families", "schema",
        "scope", "theorems",
    }, "native report field inventory mismatch")
    _require(report.get("item") == "Q25dd" and report.get("scope") == _SCOPE
             and report.get("accepted") is True and report.get("rocq_verified") is True
             and report.get("axioms") == [] and report.get("production_admission") is False
             and report.get("interim_compiler_retired") is False,
             "native report must contain checked zero-axiom development evidence only")
    _equal(report.get("theorems"), list(_THEOREMS), "native theorem inventory")
    _equal(report.get("rule_families"), list(_FAMILIES), "native rule inventory")
    controls = [_obj(c, "negative control") for c in _array(report.get("negative_controls"), "controls")]
    _equal([c.get("name") for c in controls], list(_CONTROLS), "native refusal inventory")
    _require(all(c.get("refused") is True and isinstance(c.get("site_id"), str) and c["site_id"]
                 and isinstance(c.get("reason"), str) and c["reason"] for c in controls),
             "native control lacks refusal evidence")
    prerequisites = _obj(report.get("open_prerequisites"), "native open prerequisites")
    project = holdfast_handoff_census.handoff_project(inputs["holdfast_revision"])
    _require(set(prerequisites) == {f"{project}_m1_10_selection", "Q25dh", "Q25dk"}
             and all(isinstance(v, str) and v for v in prerequisites.values()),
             "native open prerequisite inventory mismatch")
    summary = _obj(report.get("clients"), "native clients")
    observed = _obj(observations.get("clients"), "observed clients")
    _require(set(summary) == set(observed) == set(_CLIENTS), "native client inventory mismatch")
    call_frames = {} if legacy else _obj(observations["call_frames"], "native call frames")
    _require(legacy or set(call_frames) == set(_CLIENTS), "native call frame client inventory mismatch")
    clients = {}
    pilot = holdfast_handoff_census.requires_packet_decision(inputs["holdfast_revision"])
    if schema2:
        _check_schema2_observations(observations["schema2"], ir_digests, pilot=pilot, windows=windows)
    for name in _CLIENTS:
        source_sha = inputs["sources_sha256"][f"examples/{name}.hf"]
        clients[name] = _validate_observed_client(
            name, observed[name], summary[name], source_sha, schema2=schema2, windows=windows,
        )
        if not legacy:
            clients[name].update(_observed_call_frames(name, call_frames[name], observed[name]))
    execution: dict[str, object] = {}
    if slots:
        execution.update(holdfast_native_slots.verify(
            observations["slot_replay"], inputs["sources_sha256"]["examples/copy_service.hf"],
            str(clients["copy_service"]["erased_ir_sha256"]),
            records=pilot,
        ))
        if pilot:
            _check_pilot(inputs["pilot_native_sha256"], ir_digests, observations["slot_replay"])
    if service:
        holdfast_native_service.verify_frames(call_frames["copy_service"])
    comparison: dict[str, Any] | None = None
    if ir_dir is not None:
        client_raw = {name: (ir_dir / f"{name}-ir.json").read_bytes() for name in _CLIENTS}
        _equal({name: _sha(raw) for name, raw in client_raw.items()}, ir_digests, "native IR input digest")
        recomputed, programs = _read_exports(report_raw, client_raw, ir_dir=ir_dir, inputs=inputs)
        if legacy:
            del recomputed["call_frames"]
            recomputed["schema"] = _LEGACY_OBSERVATION_SCHEMA
        _equal(recomputed, observations, "recomputed native IR observations")
        authority = {name: _span_authority(program) for name, program in programs.items()}
        development = _execute(programs, inputs, qmanifest, qfiles, ir_dir)
        if not legacy and inputs["holdfast_revision"] not in _PRE_AUTHORITY_EXECUTION:
            _equal(authority, _authority_inventory(observations), "span authority census")
            development["span_authority_sites"] = authority
        execution["development_execution"] = development
        comparison = development
    elif holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
        _, calls, _ = _packet_inputs(inputs, qmanifest, qfiles)
        peaks = _proof_bounds(observations["client_proofs"])
        _retained_frame_bounds(peaks, observations)
        comparison = {"static_frame_bounds": peaks, "copy_trial": holdfast_native_copy.expected_trial(),
                      "packet_memory": holdfast_native_execution.expected_packet_memory(calls)}
    if client_proofs:
        execution.update(_client_proofs(
            observations["client_proofs"], inputs["sources_sha256"], clients, inputs["holdfast_revision"],
            comparison=comparison,
        ))
    if "optimizer" in fields:
        execution["optimizer"] = holdfast_native_opt.verify(
            observations["optimizer"], inputs["sources_sha256"], observations["client_proofs"],
            clients, call_frames, allocated=windows or expected_schema == _ALLOCATION_OBSERVATIONS, windows=windows,
            routes=routes,
        )
    return {"schema": SCHEMA, "revision": inputs["holdfast_revision"], "native_manifest_sha256": expected_manifest_sha256,
            "handoff_sha256": inputs["holdfast_handoff_sha256"], "clients": clients, "theorems": len(_THEOREMS),
            "refusal_controls": len(_CONTROLS), "proof_replayed": False, "production_admission": False,
            "interim_compiler_retired": False, "source_interpretation_checked": False,
            **({"client_schema": 2, "qualification_schema": 1} if schema2 else {}),
            "raw_ir_rechecked": ir_dir is not None, **execution}


def _retained_frame_bounds(bounds: object, observations: dict[str, Any]) -> None:
    """Recover local slot counts from the retained peaks and the authenticated call graph."""
    clients = _obj(bounds, "static frame bounds")
    _require(set(clients) == set(_CLIENTS), "static frame client inventory mismatch")
    graph = _obj(observations.get("call_frames"), "native call frames")
    for name, (_, functions) in _CLIENTS.items():
        frames = graph[name]
        totals = observations["clients"][name]["purecap_frame_check"]
        peaks = _obj(clients[name], "static frame bounds")
        _require(set(peaks) == set(functions), "static frame function inventory mismatch")
        edges = {fn: set(frames[fn]["callees"]) for fn in functions}
        slots = {"cap_slots": 0, "int_slots": 0}
        for fn in _call_order(edges):
            peak = _obj(peaks[fn], "static frame bound")
            _require(set(peak) == {"frames", "slots", *slots}, "static frame bound shape mismatch")
            local = {key: _natural(value, "static frame bound") -
                     max((peaks[callee][key] for callee in edges[fn]), default=0) for key, value in peak.items()}
            _require(local["frames"] == 1 and local["slots"] == local["int_slots"] + local["cap_slots"],
                     f"{fn} static frame depth or slot total mismatch")
            for key in slots:
                params = sum(p["slot_kind"] == key.removesuffix("_slots") for p in frames[fn]["parameters"])
                _require(local[key] >= params, f"{fn} static frame omits parameter slots")
                slots[key] += local[key]
        for key, count in slots.items():
            _equal(count, totals[f"total_{key}"], f"{name} static frame {key} census")


def verify_retained_execution(
    root: Path, manifest_path: Path, expected_manifest_sha256: str, *, verification: Mapping[str, object],
) -> dict[str, object]:
    """Check the recorded comparison, distinguishing an offline read from a fresh raw replay."""
    from vos.holdfast_q25ba import EXPECTED_ENTRY_MISMATCHES

    manifest = root / manifest_path if not manifest_path.is_absolute() else manifest_path
    files = _manifest(manifest, expected_manifest_sha256)
    _require(set(files) == {"verification.json"}, "native execution bundle member inventory mismatch")
    raw = _member(manifest, files, "verification.json")
    record = _json(raw, "native execution")
    live = verification.get("raw_ir_rechecked")
    _require(type(live) is bool and live == ("development_execution" in verification),
             "inconsistent native execution replay mode")
    execution = _obj(record.get("development_execution"), "development execution")
    _equal(record, {**verification, "raw_ir_rechecked": True, "development_execution": execution},
           "native execution identity")
    _require(all(record.get(key) is False for key in ("proof_replayed", "production_admission",
                                                     "interim_compiler_retired", "source_interpretation_checked")),
             "native execution cannot claim proof replay or admission")
    if live:
        _require(raw == (json.dumps(dict(verification), indent=2, sort_keys=True, allow_nan=False) + "\n").encode(),
                 "native execution bytes differ from raw replay")

    inputs, qmanifest, qfiles = _active_bundle(root)
    route = holdfast_pin.route_replays(root, holdfast_pin.load_pin(root))
    if route is None or route["revision"] != inputs["holdfast_revision"]:
        raise ValueError("native execution requires the active native IR selection")
    ir = route["native_ir"]
    _equal(record.get("revision"), route["revision"], "native execution revision")
    _equal(record.get("native_manifest_sha256"), ir["sha256"], "native execution IR digest")
    _equal(record.get("handoff_sha256"), inputs["holdfast_handoff_sha256"], "native execution handoff")
    ir_manifest = root / holdfast_pin.EVIDENCE_REL / ir["path"]
    observations = _json(_member(ir_manifest, _manifest(ir_manifest, ir["sha256"]), "native-observations.json"),
                         "native observations")
    digest, calls, controls = _packet_inputs(inputs, qmanifest, qfiles)
    # The previous export stopped before reading metadata. Only schema 2 carries executable arms.
    boundaries: dict[str, object] = {}
    if holdfast_handoff_census.requires_packet_schedule(inputs["holdfast_revision"]):
        boundaries["packet_stream"] = holdfast_stream.expected()
    schema2 = holdfast_handoff_census.requires_native_v2(inputs["holdfast_revision"])
    if schema2:
        boundaries["copy_transitions"] = holdfast_native_execution.COPY_TRANSITION_CASES
        boundaries["copy_trial"] = holdfast_native_copy.expected_trial()
        if holdfast_handoff_census.requires_slots(inputs["holdfast_revision"]):
            boundaries["copy_slots"] = holdfast_native_slots.expected(
                records=holdfast_handoff_census.requires_packet_decision(inputs["holdfast_revision"]),
            )
        if holdfast_handoff_census.requires_packet_instance(inputs["holdfast_revision"]):
            boundaries["copy_service"] = holdfast_native_copy.service_checks(
                None, interleaved=holdfast_handoff_census.requires_packet_verdict(inputs["holdfast_revision"]),
            )
        if holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
            boundaries["client_histories"] = holdfast_native_history.exercise(None)
        if holdfast_handoff_census.requires_packet_sentry(inputs["holdfast_revision"]):
            boundaries["guard_controls"] = holdfast_native_history.guard_controls(None)
    if holdfast_handoff_census.requires_representation(inputs["holdfast_revision"]):
        boundaries["packet_memory"] = holdfast_native_execution.expected_packet_memory(calls)
    if inputs["holdfast_revision"] not in _PRE_AUTHORITY_EXECUTION:
        boundaries["span_authority_sites"] = _authority_inventory(observations)
    if inputs["holdfast_revision"] not in _PRE_BOUNDARY_EXECUTION:
        boundaries["packet_boundary_cases"] = {
            "success": 10, "FramingShort": 11, "BadMagicOrFlags": 5, "LengthOutOfBounds": 4, "ChecksumRejected": 5,
        }
        boundaries["copy_entry_authority"] = {
            name: ["refused_no_rights", "refused_write_only", "refused_read_only",
                   "refused_short_metadata" if schema2 else "blocked_at_META_BYTES"]
            for name in ("Submit", "Take")
        }
    _equal(execution, {
        **boundaries,
        "qualification_sha256": digest,
        "matched_packet_calls": [call["case"] for call in calls],
        "detected_packet_controls": {name: EXPECTED_ENTRY_MISMATCHES[name] for name in controls},
        "copy_cases": {"CopyStagedPrefix": 5, "DecodeSlotState": 256, "InitGeneration": 3,
                       "PayloadLimit": 2, "ReadU32": 3, "RingOccupancy": 256 ** 2 + 2},
        "copy_guard_refusals": {"CanSubmit": 2, "CanTake": 2},
        "copy_interpretation_gaps": _NO_GAPS if schema2 else {
            "empty_match_bodies": ["CanTransitionSlot", "LowByte", "SlotStateCode", "UsizeToU32"],
            "missing_constructor_patterns": ["CanSubmit", "CanTake", "CanTransitionSlot", "HasLiveRequestId",
                                             "LowByte", "SlotStateCode", "Submit", "Take", "UsizeToU32"],
            "unbound_names": ["CAPACITY", "LIMIT_FLUSH", "LIMIT_POLL_STATUS", "LIMIT_QUERY_GEOMETRY",
                              "LIMIT_READ_EXTENT", "LIMIT_WRITE_EXTENT", "MAX_PAYLOAD", "META_BYTES",
                              "META_STRIDE", "OPERATION_COUNT", "STAGE_STRIDE", "STAGING_BYTES"],
        },
        "static_frame_bounds": execution.get("static_frame_bounds"),
        "full_interpretation_checked": False,
    }, "native execution coverage or claims")
    _retained_frame_bounds(execution.get("static_frame_bounds"), observations)
    if holdfast_handoff_census.requires_packet_execution(inputs["holdfast_revision"]):
        _equal(execution["static_frame_bounds"], _proof_bounds(observations["client_proofs"]), "executed frame maxima")
    return {"revision": route["revision"], "execution_manifest_sha256": expected_manifest_sha256,
            **({"packet_stream": boundaries["packet_stream"]} if "packet_stream" in boundaries else {}),
            **({"copy_slots": boundaries["copy_slots"]} if "copy_slots" in boundaries else {}),
            **({"copy_service": boundaries["copy_service"]} if "copy_service" in boundaries else {}),
            **({"client_histories": boundaries["client_histories"]} if "client_histories" in boundaries else {}),
            **({"guard_controls": boundaries["guard_controls"]} if "guard_controls" in boundaries else {}),
            **({"copy_trial": boundaries["copy_trial"], "copy_transitions": boundaries["copy_transitions"]}
               if schema2 else {}),
            "packet_memory_sha256": _sha(_canonical(execution["packet_memory"])) if "packet_memory" in execution else None,
            "span_authority_sites": boundaries.get("span_authority_sites"),
            "retained_execution_checked": True, "raw_ir_rechecked": live,
            "matched_packet_calls": len(calls), "detected_packet_controls": len(controls),
            "full_interpretation_checked": False, "proof_replayed": False, "production_admission": False,
            "interim_compiler_retired": False, "source_interpretation_checked": False}
