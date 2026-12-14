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
from pathlib import Path
from typing import Any, Final, cast

from vos import holdfast_handoff_census, holdfast_native_execution, holdfast_pin
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

SCHEMA: Final = "verifiedos-holdfast-native-ir/1"
_SCOPE: Final = "holdfast-native-stage0-ir-v1"
_OBSERVATION_SCHEMA: Final = "verifiedos-holdfast-native-ir-observations/2"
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
# (361771847). Neither changed the scalar target. Bind each historical producer
# to its own edition so a new producer cannot inherit this review.
_BEFORE_RENAME: Final = "9b2ef2770a8092319e5fe3ec5a99efc9d1babc02d47ae2f85766f347f39945e1"
_AFTER_RENAME: Final = "cd21abe4399eaeb4ccbbf6a3b88452effead7e3b0df3a631caec58094c1c7f20"
_RVY_COMPARISON: Final = "d13537a7ffb18e54097a7dce207e07399c40a6f5abe6f0ae2149e090c971564a"
_RETAINED_PROFILES: Final = {
    "72816185b77746ce789660e8e30a172abdb9dcce": _BEFORE_RENAME,
    holdfast_handoff_census.REVIEWED_REVISION: _BEFORE_RENAME,
    "6bd31752d5834781dab8b3a5d3996bac2c4bf29b": _AFTER_RENAME,
}
_TARGET_PATHS: Final = (
    _ISA_PROFILE,
    "docs/implementation/contracts/purecap-abi.md",
    "model/config/verifiedos.json",
)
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
    """Delete proof ghosts from the retained list of instructions."""
    if isinstance(tree, dict):
        _require(tree.get("op") != "proof_ghost", "proof ghost outside instruction list")
        return {key: _erase(value) for key, value in tree.items()}
    if isinstance(tree, list):
        return [_erase(item) for item in tree
                if not (isinstance(item, dict) and item.get("op") == "proof_ghost")]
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


def _validate_client(name: str, doc: dict[str, Any], summary: object, source_sha: str) -> dict[str, object]:
    module, function_names = _CLIENTS[name]
    source_path = f"examples/{name}.hf"
    header = {"schema": 1, "scope": _SCOPE, "module": module, "source_path": source_path,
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


def observe_documents(report_raw: bytes, client_raw: Mapping[str, bytes]) -> dict[str, object]:
    """Read native-only emitted IR and produce non-reconstructive observations.

    The caller must authenticate the source closure; neither the intermediate
    instructions nor source spans are returned or retained by this projection.
    """
    observations, _ = _read_exports(report_raw, client_raw)
    return observations


def _read_exports(
    report_raw: bytes, client_raw: Mapping[str, bytes],
) -> tuple[dict[str, object], dict[str, dict[str, Any]]]:
    report = _json(report_raw, "Stage 0 report")
    summaries = _obj(report.get("clients"), "report clients")
    _require(set(client_raw) == set(summaries) == set(_CLIENTS), "native client inventory mismatch")
    observed = {}
    call_frames = {}
    programs = {}
    for name, raw in client_raw.items():
        summary = _obj(summaries[name], "report client")
        source_sha = summary.get("source_sha256")
        if not isinstance(source_sha, str) or _SHA256.fullmatch(source_sha) is None:
            raise ValueError("client source digest is missing")
        doc = _json(raw, name)
        observed[name] = _validate_client(name, doc, summary, source_sha)
        functions = doc["erased_ir"]["functions"]
        call_frames[name] = _call_frames(functions)
        programs[name] = {fn["name"]: fn for fn in functions}
    return ({"schema": _OBSERVATION_SCHEMA, "report_sha256": _sha(report_raw),
             "client_ir_sha256": {name: _sha(raw) for name, raw in client_raw.items()},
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


def _validate_observed_client(name: str, observed: object, summary: object, source_sha: str) -> dict[str, object]:
    _equal(summary, observed, f"{name} report summary")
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
    handoff = _json(_member(qmanifest, qfiles, "verifiedos-handoff.json.gz", compressed=True), "handoff")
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
    _require(all(isinstance(sha, str) and _SHA256.fullmatch(sha) is not None for sha in sources.values())
             and native.get("module_sha256") == sources[_SOURCE_PRODUCER], "Q25dd source closure mismatch")
    target = {path: _sha((root / path).read_bytes()) for path in _TARGET_PATHS}
    profile = _obj(_obj(handoff.get(f"{project}_tools"), "handoff tools").get("profile"), "handoff profile")
    _equal(profile.get("sha256"), target["model/config/verifiedos.json"], "handoff configuration")
    return ({"holdfast_revision": revision, "holdfast_handoff_sha256": handoff_digest,
             "q25ba_manifest_sha256": qsha, "sources_sha256": sources, "reviewed_verifiedos_inputs_sha256": target},
            qmanifest, qfiles)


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


def _execute(
    programs: dict[str, dict[str, Any]], inputs: dict[str, Any], qmanifest: Path, qfiles: dict[str, Any],
) -> dict[str, object]:
    from vos.holdfast_q25ba import EXPECTED_ENTRY_MISMATCHES

    digest, calls, controls = _packet_inputs(inputs, qmanifest, qfiles)
    try:
        memory = holdfast_native_execution.packet_checks(programs["first_slice"], calls)
        detected = {}
        for name, case in _PACKET_CONTROLS:
            holdfast_native_execution.packet_control(
                programs["first_slice"], calls, controls[name], case, EXPECTED_ENTRY_MISMATCHES[name],
            )
            detected[name] = EXPECTED_ENTRY_MISMATCHES[name]
        boundaries: dict[str, object] = {}
        if inputs["holdfast_revision"] not in _PRE_BOUNDARY_EXECUTION:
            boundaries["packet_boundary_cases"] = holdfast_native_execution.packet_boundary_checks(programs["first_slice"])
            boundaries["copy_entry_authority"] = holdfast_native_execution.copy_entry_checks(programs["copy_service"])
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
    _equal(observations.get("schema"), _LEGACY_OBSERVATION_SCHEMA if legacy else _OBSERVATION_SCHEMA,
           "native observation schema")
    fields = {"schema", "report_sha256", "client_ir_sha256", "clients", "proof_replayed", "source_interpretation_checked"}
    _require(set(observations) == (fields if legacy else fields | {"call_frames"}), "native observation inventory mismatch")
    _equal(observations.get("report_sha256"), _sha(report_raw), "observations report binding")
    _require(observations.get("proof_replayed") is False and observations.get("source_interpretation_checked") is False,
             "native observations cannot claim proof replay or source interpretation")
    ir_digests = _obj(observations.get("client_ir_sha256"), "native observations IR digests")
    _require(set(ir_digests) == set(_CLIENTS)
             and all(isinstance(value, str) and _SHA256.fullmatch(value) is not None for value in ir_digests.values()),
             "native observations lack exact IR digests")
    recorded = _obj(bindings.get("reviewed_verifiedos_inputs_sha256"), "native target bindings")
    target = inputs["reviewed_verifiedos_inputs_sha256"]
    historical = _RETAINED_PROFILES.get(inputs["holdfast_revision"])
    if (historical is not None and recorded.get(_ISA_PROFILE) == historical
            and target[_ISA_PROFILE] in {_AFTER_RENAME, _RVY_COMPARISON}):
        target = {**target, _ISA_PROFILE: historical}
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
    for name in _CLIENTS:
        source_sha = inputs["sources_sha256"][f"examples/{name}.hf"]
        clients[name] = _validate_observed_client(name, observed[name], summary[name], source_sha)
        if not legacy:
            clients[name].update(_observed_call_frames(name, call_frames[name], observed[name]))
    execution = {}
    if ir_dir is not None:
        client_raw = {name: (ir_dir / f"{name}-ir.json").read_bytes() for name in _CLIENTS}
        _equal({name: _sha(raw) for name, raw in client_raw.items()}, ir_digests, "native IR input digest")
        recomputed, programs = _read_exports(report_raw, client_raw)
        if legacy:
            del recomputed["call_frames"]
            recomputed["schema"] = _LEGACY_OBSERVATION_SCHEMA
        _equal(recomputed, observations, "recomputed native IR observations")
        authority = {name: _span_authority(program) for name, program in programs.items()}
        development = _execute(programs, inputs, qmanifest, qfiles)
        if not legacy and inputs["holdfast_revision"] not in _PRE_AUTHORITY_EXECUTION:
            _equal(authority, _authority_inventory(observations), "span authority census")
            development["span_authority_sites"] = authority
        execution["development_execution"] = development
    return {"schema": SCHEMA, "revision": inputs["holdfast_revision"], "native_manifest_sha256": expected_manifest_sha256,
            "handoff_sha256": inputs["holdfast_handoff_sha256"], "clients": clients, "theorems": len(_THEOREMS),
            "refusal_controls": len(_CONTROLS), "proof_replayed": False, "production_admission": False,
            "interim_compiler_retired": False, "source_interpretation_checked": False,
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
    # The reviewed finite campaign and known export omissions are part of the receipt contract.
    boundaries: dict[str, object] = {}
    if holdfast_handoff_census.requires_representation(inputs["holdfast_revision"]):
        boundaries["packet_memory"] = holdfast_native_execution.expected_packet_memory(calls)
    if inputs["holdfast_revision"] not in _PRE_AUTHORITY_EXECUTION:
        boundaries["span_authority_sites"] = _authority_inventory(observations)
    if inputs["holdfast_revision"] not in _PRE_BOUNDARY_EXECUTION:
        boundaries["packet_boundary_cases"] = {
            "success": 10, "FramingShort": 11, "BadMagicOrFlags": 5, "LengthOutOfBounds": 4, "ChecksumRejected": 5,
        }
        boundaries["copy_entry_authority"] = {
            name: ["refused_no_rights", "refused_write_only", "refused_read_only", "blocked_at_META_BYTES"]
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
        "copy_interpretation_gaps": {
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
    return {"revision": route["revision"], "execution_manifest_sha256": expected_manifest_sha256,
            "packet_memory_sha256": _sha(_canonical(execution["packet_memory"])) if "packet_memory" in execution else None,
            "span_authority_sites": boundaries.get("span_authority_sites"),
            "retained_execution_checked": True, "raw_ir_rechecked": live,
            "matched_packet_calls": len(calls), "detected_packet_controls": len(controls),
            "full_interpretation_checked": False, "proof_replayed": False, "production_admission": False,
            "interim_compiler_retired": False, "source_interpretation_checked": False}
