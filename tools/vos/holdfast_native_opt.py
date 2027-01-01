# SPDX-License-Identifier: Apache-2.0
"""Join Stage 0 translation validation to the exact native packet and copy trials."""

import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any, Final

from vos import holdfast_native_resources, holdfast_native_service
from vos.holdfast_native_execution import Machine
from vos.receipts import digest_bytes

type Row = dict[str, Any]
_UNITS: Final = ("loops", "specialize", "inline", "pipeline")
SOURCES: Final = (
    *(f"tools/rocq/native_stage0_{unit}.v" for unit in (*_UNITS, "control", "opt", "opt_trace", "opt_clients")),
    "tools/toolchain/native_stage0_opt.py", "tools/toolchain/native_stage0_opt_replay.py",
    "tools/toolchain/native_stage0_pipeline.py",
)
ALLOCATION_SOURCES: Final = tuple(f"tools/rocq/native_stage0_{unit}.v" for unit in holdfast_native_resources.UNITS)
WINDOW_SOURCES: Final = tuple(f"tools/rocq/{unit}.v" for unit in (
    "packet_guard_words", "packet_image_flow", "packet_caller_words", "packet_steps",
    "native_stage0_window", "native_stage0_return", "native_stage0_reuse",
))
ROUTE_SOURCES: Final = tuple(f"tools/rocq/native_stage0_{unit}.v" for unit in (
    "overflow", "arguments", "destination", "activation", "path", "unwind", "route",
))
LINK_SOURCES: Final = tuple(f"tools/rocq/native_stage0_{unit}.v" for unit in (
    "link", "link_words", "dispatch", "relocations", "branches", "cursors", "invoke", "envelope",
    "representation", "low_byte", "low_call", "word", "word_call", "word_image",
))
_ARGUMENTS: Final = {
    "HasLiveRequestId": "wireIdx", "CanSubmit": "ring.Produced", "Submit": "ring.Produced",
    "CanTake": "ring.Consumed", "Take": "ring.Consumed",
}
_OCCUPANCY: Final = {
    "ViewValid": "produced, consumed",
    **dict.fromkeys(("InitGeneration", "HasLiveRequestId", "CanSubmit", "CanTake"), "ring.Produced, ring.Consumed"),
}


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _check(value: object, expected: object, label: str) -> None:
    if _canonical(value) != _canonical(expected):
        raise ValueError(f"native optimizer {label} mismatch")


def _widen(program: Row, source: bytes) -> tuple[Row, bytes]:
    """Rebuild the one-token negative control with all dependent coordinates."""
    if source.count(b"index & 63u32") != 1:
        raise ValueError("missing or repeated SlotIndex mask")
    offset = source.index(b"index & 63u32") + len(b"index & ")
    wider = source[:offset] + b"127" + source[offset + 2:]

    def relocate(node: object) -> None:
        if isinstance(node, list):
            for element in node:
                relocate(element)
        if isinstance(node, dict):
            if "span" in node:
                start, end = node["span"]
                left, right = start + (start > offset), end + (end > offset)
                node["span"] = [left, right]
                if "site_id" in node:
                    node["site_id"] = node["site_id"].replace(f"@{start}:{end}#", f"@{left}:{right}#")
                if (start, end) == (offset, offset + 5) and node.get("literal") == "63":
                    node["literal"] = "127"
            for field in node.values():
                relocate(field)

    changed = deepcopy(program)
    relocate(changed)
    changed.update(source_path="optimizer-probe/copy_service.hf", source_sha256=digest_bytes(wider))
    return changed, wider


def _decision(mask: int, *, incremental: bool = False) -> Row:
    safe = mask < 64
    result: Row = {
        "capacity": 64, "mask": mask, "decision": "eliminated" if safe else "retained",
        "call_decision": "inlined" if safe else "retained",
    }
    for index in ((64, 65) if incremental else (64,)):
        raw = index & mask
        result[f"index_{index}"] = {"raw": raw, "guard": raw < 64, "result": raw if raw < 64 else 0}
    return result


def _site(source: bytes, node: Row, text: str) -> Row:
    start, end = node["span"]
    if not 0 <= start < end <= len(source) or source[start:end] != text.encode():
        raise ValueError(f"native optimizer site differs from source: {text}")
    return {"site_id": node["site_id"], "span": node["span"]}


def _provider(program: Row, name: str) -> Row:
    function, = [item for item in program["functions"] if item["name"] == name]
    return {
        "declaration": f"{program['module']}.{name}", "dispatch_id": holdfast_native_service.FUNCTIONS.index(name),
        "frame_sha256": digest_bytes(_canonical(function["frame"])),
        "signature_sha256": digest_bytes(_canonical([function["parameters"], function["result_type"]])),
    }


def _calls(program: Row, source: bytes, target: str, arguments: Mapping[str, str]) -> list[Row]:
    calls: list[Row] = []

    def operand(argument: Row) -> str:
        if argument["op"] == "var" and isinstance(argument["name"], str):
            return argument["name"]
        if argument["op"] == "read_field" and argument["target"]["op"] == "var":
            return f"{argument['target']['name']}.{argument['field']}"
        raise ValueError(f"unexpected {target} operand")

    def collect(name: str, node: object) -> None:
        if isinstance(node, dict):
            if node.get("op") == "call_static" and node["callee"] == target:
                args = ", ".join(map(operand, node["args"]))
                _check(args, arguments.get(name), f"{target} operand")
                calls.append({"function": name, **_site(source, node, f"{target}({args})")})
            for value in node.values():
                collect(name, value)
        elif isinstance(node, list):
            for item in node:
                collect(name, item)

    for function in program["functions"]:
        collect(function["name"], function["frame"])
    _check([call["function"] for call in calls], list(arguments), f"{target} callers")
    return calls


def _index(program: Row, source: bytes, mask: int, *, incremental: bool = False) -> Row:
    """Match every call to its actual operand and exercise both guard outcomes."""
    functions = {item["name"]: item for item in program["functions"]}
    binding, branch, _ = functions["SlotIndex"]["frame"]["body"]["stmts"]
    # Both masks discard every bit above the low seven. The first index
    # outside the queue distinguishes the wider checked and unchecked paths.
    for index in range(128):
        raw = index & mask
        machine = Machine(functions, bytearray())
        result = machine.call("SlotIndex", index)
        _check((result, machine.events), (raw if raw < 64 else 0, []), f"SlotIndex({index})")
    return {
        **_decision(mask, incremental=incremental),
        **({"provider": _provider(program, "SlotIndex")} if incremental else {}),
        "source_sha256": digest_bytes(source), "ir_sha256": digest_bytes(_canonical(program)),
        "mask_expression": _site(source, binding["expr"], f"index & {mask}u32"),
        "guard": _site(source, branch["cond"], "raw < CAPACITY"),
        "calls": _calls(program, source, "SlotIndex", _ARGUMENTS),
    }


def _package_reuse(original: Row, changed: Row) -> Row:
    """Predict the result of relinking versus rebuilding the two-pass and opaque callers."""
    # In this package fixture index 8 denotes a forwarding wrapper. Only its
    # dependency shares an entry with the copy-service dispatcher.
    providers = [
        {"id": 8, "path": ["Public.Index", "Adapter.Index"]},
        {"id": holdfast_native_service.FUNCTIONS.index("SlotIndex"),
         "path": ["Library.Slot", "Bridge.Slot", "Provider.Slot"]},
    ]
    old = original["index_65"]["result"]
    fresh = changed["index_65"]["result"]
    if original["call_decision"] != "inlined" or old == fresh:
        raise ValueError("package probe does not distinguish a copied provider from a relinked call")
    return {
        "argument": 65, "copied_providers": providers,
        "policies": [
            {"policy": "TwoPass", "reuse": False, "original_calls_remaining": 0,
             "old_caller_with_changed_provider": old, "rebuilt_result": fresh},
            {"policy": "OpaqueCall", "reuse": True, "original_calls_remaining": 1,
             "old_caller_with_changed_provider": fresh, "rebuilt_result": fresh},
        ],
    }


def _check_package(observed: object, original: Row, changed: Row) -> Row:
    """Require the same public entry and signature with a different definition."""
    before, after = original["provider"], changed["provider"]
    for field in ("dispatch_id", "declaration", "signature_sha256"):
        _check(before[field], after[field], f"package provider {field}")
    if before["frame_sha256"] == after["frame_sha256"]:
        raise ValueError("package probe did not change the provider frame")
    expected = _package_reuse(original, changed)
    _check(observed, expected, "package reuse")
    return expected


# The full report contains source offsets and per-site rewrites. Keep the
# reviewed identity here and retain only non-reconstructive observations.
_REPORT: Final = "c8b358027e2d839745307dec25808d198b26a7a3a81717d218343620787d2cdc"
_EFFECTS: Final = {
    "first_slice": "87cede42626366eb3dbb318ff36f90d28a89efad4b47cb2aaa3f1384c0817d40",
    "copy_service": "66448fcffce54e4530d9799b0302c428ad84beba4cd868220a5b5077c16c3cff",
}
_ALLOCATION_REPORT: Final = "5b6cc550fff7f4958b6109b2b0d0d0677c2e3babecb4acd528a9bc95e5d3d061"
_ALLOCATION_EFFECTS: Final = {
    "first_slice": "fda1fd0a719680a8445446d02a2c4c37d4518e56d08391dd6f6df3feded5b4f4",
    "copy_service": "95dfebde3acaa15b4e6859c33670b38274f4ce960a029b8ad76ac9b674a349fc",
}
_WINDOW_REPORT: Final = "f63ac2d2d30ec7f95a416252d04fe82793333e12c20b028275db1691398c09e7"
_WINDOW_EFFECTS: Final = {
    "first_slice": "cb8dc2fb7e1d5107883ee21e9904d72c74232f080793374b0b051552cc333298",
    "copy_service": "db82e346957b6acbcc0c22bd297340a01af3f1a8c80d8cf49fee9abb68178d85",
}
_ROUTE_REPORT: Final = "fc08447bed7f6c69110029635e17f8866a1d180f8a8cbc56478bb25e387bbb44"
_ROUTE_EFFECTS: Final = {
    "first_slice": "779ab97a9c28831a8620282c7fdac8b2eb03962007329bcd7b59f42e5c6b877a",
    "copy_service": "a9445358a3b08329e7c5ad657a462803ec9c338f6cbee39abd315a77cd4d793f",
}
_LINK_REPORT: Final = "a30c25fc13acccb31b6006fbdd2b8075d94f3337400c1f570a29e2d6644f5bc7"
_LINK_EFFECTS: Final = {
    "first_slice": "7f318ed972e99ed88403c1618e91e8d5095f0cdd5c66f653a8b70c116d5efcec",
    "copy_service": "c189be7c548e768481f0d5c2a4ee5a4df344fc26f7bec7150b2492937fa754f7",
}
_PIPELINE: Final = (
    "StagePass.guarded", "StagePass.budget", "StageLoops.traces", "StageLoops.verified", "StageLoops.controls",
    "StageSpecialize.learned", "StageSpecialize.traces", "StageSpecialize.peak_unchanged", "StageSpecialize.verified",
    "StageInline.arguments", "StageInline.call", "StageInline.traces", "StageInline.bound", "StageInline.verified",
    "StagePipeline.linked", "StagePipeline.verified", "StagePipeline.guarded_at", "StagePipeline.invoke",
    "StagePipeline.publication", "StagePipeline.exports", "StagePipeline.controls",
)
_CLIENT_THEOREMS: Final = (
    "packet_effects.client_erasure", "packet_effects.pipeline_checks",
    "packet_effects.pipeline_execution_3", "packet_effects.pipeline_execution_9",
    "slots_effects.client_erasure", "slots_effects.pipeline_checks", "slots_effects.pipeline_execution_0",
)
_PROVIDER_THEOREMS: Final = tuple(f"StageProviders.{claim}" for claim in (
    "linked_inputs", "same_copies", "exact_build", "preservation", "guarded",
    "relocation_free", "opaque_relink", "origin_controls", "malformed",
))


def _qualification(*, allocated: bool, windows: bool, routes: bool, linked: bool) -> tuple[str, dict[str, str]]:
    if linked and not routes:
        raise ValueError("linked native calls require verified call routes")
    if routes:
        if not windows or not allocated:
            raise ValueError("native call routes require both allocations and caller saves")
        return (_LINK_REPORT, _LINK_EFFECTS) if linked else (_ROUTE_REPORT, _ROUTE_EFFECTS)
    if windows:
        return _WINDOW_REPORT, _WINDOW_EFFECTS
    return (_ALLOCATION_REPORT, _ALLOCATION_EFFECTS) if allocated else (_REPORT, _EFFECTS)


def observe(
    report: Row, program: Row, source: bytes, *, allocations: Mapping[str, Row] | None, windows: bool = False,
    routes: bool = False, linked: bool = False,
) -> Row:
    """Check both SlotIndex projections and live spill declarations before stripping source locations."""
    digest = digest_bytes(_canonical(report))
    expected, _ = _qualification(allocated=allocations is not None, windows=windows, routes=routes, linked=linked)
    _check(digest, expected, "qualification digest")
    translation = report["translation_validation"]
    probes = translation["probes"]
    service = probes["copy_service"]["pipeline"]
    try:
        original = _index(program, source, 63, incremental=windows)
        changed, wider = _widen(program, source)
        wide = _index(changed, wider, 127, incremental=windows)
        incremental: Row = {}
        if windows:
            occupancy = _provider(program, "RingOccupancy")
            _check(_provider(changed, "RingOccupancy"), occupancy, "unchanged occupancy provider")
            _check(service["ring_occupancy"], {
                "provider": occupancy, "calls": _calls(program, source, "RingOccupancy", _OCCUPANCY),
            }, "RingOccupancy projection")
            providers = [original["provider"], wide["provider"], occupancy]
            incremental = {
                "providers_sha256": digest_bytes(_canonical(providers)),
                "reuse_after_mask_change": service["reuse_after_mask_change"],
            }
            if routes:
                incremental["package_reuse"] = _check_package(service.get("package_reuse"), original, wide)
    except (KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError(f"malformed SlotIndex program: {error}") from error
    _check(service["slot_index"], [original, wide], "SlotIndex projections")
    return {
        "report_sha256": digest, "scope": report["scope"], "accepted": report["accepted"],
        "rocq_verified": report["rocq_verified"], "axioms": report["axioms"],
        "production_admission": translation["production_admission"], "proof_sha256": translation["proof_sha256"],
        "translation_verified": translation["rocq_verified"],
        "pipeline_sha256": translation["pipeline_sha256"], "pipeline_theorems": translation["pipeline_theorems"],
        "clients": {
            name: {
                **report["clients"][name],
                "effect_proof_sha256": probe["effect_proof_sha256"],
                "projection_sha256": probe["after_projection_sha256"],
                "projected_functions": probe["projected_functions"],
                "depth": probe["pipeline"]["depth"],
                "annotated_sha256": probe["pipeline"]["annotated_sha256"],
            }
            for name, probe in probes.items()
        },
        "checksum_offsets": probes["first_slice"]["pipeline"]["checksum_offsets"],
        "checksum_guards": probes["first_slice"]["pipeline"]["checksum_guards"],
        "view_valid_frame_peak": service["view_valid_frame_peak"],
        **incremental,
        **({"resources": holdfast_native_resources.observe(probes, allocations, windows=windows, routes=routes, linked=linked)}
           if allocations is not None else {}),
        "slot_index": [
            {**_decision(row["mask"], incremental=windows),
             "source_sha256": row["source_sha256"], "ir_sha256": row["ir_sha256"],
             "callers": [call["function"] for call in row["calls"]]}
            for row in service["slot_index"]
        ],
    }


def verify(
    observation: object, sources: Mapping[str, str], proofs: Row, clients: Mapping[str, Row], call_frames: Row,
    *, allocated: bool, windows: bool = False, routes: bool = False, linked: bool = False,
) -> Row:
    """Reconstruct the two proof subjects from the independently checked exports and graph."""
    frames = call_frames["copy_service"]
    callers = {name: frame["callees"]["SlotIndex"] for name, frame in frames.items() if "SlotIndex" in frame["callees"]}
    _check(callers, dict.fromkeys(_ARGUMENTS, 1), "SlotIndex static calls")
    report, effects = _qualification(allocated=allocated, windows=windows, routes=routes, linked=linked)
    units = [f"native_stage0_{unit}.v" for unit in _UNITS]
    theorems = list(_PIPELINE)
    summary: Row = {}
    incremental: Row = {}
    if windows:
        graph = {name: row["callees"] for name, row in frames.items()}
        occupancy = {name: row["RingOccupancy"] for name, row in graph.items() if "RingOccupancy" in row}
        _check(occupancy, dict.fromkeys(_OCCUPANCY, 1), "RingOccupancy static calls")
        incremental = {
            "providers_sha256": "ee31688515d64dc04dafdc0344c4308ba638faa46c2ecf9bcce81a41820c114e",
            "reuse_after_mask_change": holdfast_native_service.mask_reuse(graph),
        }
    if allocated:
        units.extend(path.removeprefix("tools/rocq/") for path in ALLOCATION_SOURCES)
        if windows:
            units.extend(path.removeprefix("tools/rocq/") for path in WINDOW_SOURCES)
        if routes:
            units.extend(path.removeprefix("tools/rocq/") for path in ROUTE_SOURCES)
            if linked:
                units.extend(path.removeprefix("tools/rocq/") for path in LINK_SOURCES)
            theorems.extend(holdfast_native_resources.LINK_THEOREMS if linked else holdfast_native_resources.ROUTE_THEOREMS)
        else:
            theorems.extend(holdfast_native_resources.WINDOW_THEOREMS if windows else holdfast_native_resources.THEOREMS)
        if not isinstance(observation, dict):
            raise ValueError("native optimizer translation validation requires an object")
        observation = dict(observation)
        summary["resources"] = holdfast_native_resources.verify(
            observation.pop("resources", None), call_frames, proofs, windows=windows, routes=routes, linked=linked,
        )
    theorems.extend(_CLIENT_THEOREMS)
    expected_clients = {}
    for name, kind, module, depth in (
        ("first_slice", "packet", "HoldFast.FirstSlice", 48),
        ("copy_service", "service", "Examples.CopyService", 4256),
    ):
        proof = proofs[kind]
        client = clients[name]
        ghost = client["erased_ghost_nodes"]
        nodes = client["runtime_nodes"]
        functions = proof["functions"] if kind == "packet" else [*proof["functions"], "ViewValid"]
        expected_clients[name] = {
            "module": module, "effect_proof_sha256": effects[name],
            "input_ir_sha256": proof["frames"]["annotated_sha256"],
            "annotated_sha256": proof["frames"]["annotated_sha256"],
            "optimized_ir_sha256": client["erased_ir_sha256"], "projection_sha256": proof["projection_sha256"],
            "projected_functions": functions, "nodes_before": nodes + ghost, "nodes_after": nodes,
            "idempotent": True, "depth": depth, "total_rewrites": 2 * ghost,
            "rewrites_by_pass": {
                "ghost_erasure": ghost, "nop_seq_elim": ghost, "algebraic_identity": 0, "const_fold": 0,
                "cap_attenuate_identity": 0, "dead_after_fail_exit": 0, "dead_branch_elim": 0, "zero_loop_elim": 0,
            },
        }
    peak = proofs["service"]["frames"]["static_frame_bounds"]["ViewValid"]["frames"]
    decisions = [_decision(mask, incremental=windows) for mask in (63, 127)]
    if routes:
        theorems.extend(_PROVIDER_THEOREMS)
        incremental["package_reuse"] = _package_reuse(decisions[0], decisions[1])
    wide_ir = ("38d4adf9064d85282b6650d2d06706f2126ff562db3fbc9406b9d67459de4a37" if windows else
               "f565396c0fce760aafe5fcfd5bbd5159fa5c0ec1e515b8c010526e6435ae44ea")
    wide_source = ("a098915a5f6c02551dbdd771bbaedc67ed89c193e3d7ed58e3f0f56699e6c78e" if windows else
                   "dba90336c2b5f4f54c234f32c22908dc51e0d0145d44242213ea54ec5a5a3954")
    _check(observation, {
        **incremental,
        "report_sha256": report, "scope": "holdfast-native-stage0-opt-v1", "accepted": True,
        "rocq_verified": True, "axioms": [], "production_admission": False,
        "translation_verified": True, "proof_sha256": sources["tools/rocq/native_stage0_opt_clients.v"],
        "pipeline_sha256": {unit: sources[f"tools/rocq/{unit}"] for unit in units},
        "pipeline_theorems": theorems, "clients": expected_clients,
        "checksum_offsets": list(range(4, 8)), "checksum_guards": 4, "view_valid_frame_peak": [peak, 1],
        "slot_index": [
            {**decisions[0], "callers": list(_ARGUMENTS), "ir_sha256": clients["copy_service"]["erased_ir_sha256"],
             "source_sha256": sources["examples/copy_service.hf"]},
            {**decisions[1], "callers": list(_ARGUMENTS), "ir_sha256": wide_ir, "source_sha256": wide_source},
        ],
    }, "translation validation")
    return {
        **summary, "report_sha256": report, "pipeline_theorems": len(theorems), "view_valid_frame_peak": [peak, 1],
        **incremental, "slot_index_callers": sorted(callers), "slot_index_decisions": decisions,
        "checksum_offsets": list(range(4, 8)), "production_admission": False,
    }
