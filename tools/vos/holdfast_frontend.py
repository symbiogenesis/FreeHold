# SPDX-License-Identifier: Apache-2.0
"""Cross-check the bounded frontend trial against both client lowerings."""

import hashlib
import json
from collections.abc import Mapping
from typing import Any, Final

from vos import holdfast_handoff_census

type Record = Mapping[str, Any]

_THEOREMS: Final = [
    "source_package_accepts_exact_binding", "stale_source_digest_refused",
    "guarded_partial_op_binds_primitive_and_in_range", "unguarded_partial_op_refused",
    "explicit_inferred_literal_equiv", "explicit_inferred_range_and_let_equiv",
    "conflicting_width_suffix_and_oob_refused", "proof_erasure_commutes_with_eval",
    "proof_insertion_preserves_erased_projection", "exhausted_budget_never_discharges",
    "discharged_goal_implies_valid",
]
_CONTROLS: Final = [
    "ambiguous_runtime_literal", "conflicting_width_suffix", "conflicting_range_suffix", "out_of_range_literal",
    "unstable_index_expression", "unguarded_partial_overflow", "exhausted_analysis_budget", "stale_source_digest",
    "stale_syntax_snapshot", "tampered_partial_guard",
]
_OPERATORS: Final = ["%", "*", "+", "-", "/", "ShiftLeft", "ShiftRight", "unary-"]
_PAIRS: Final = ["width_boundaries_and_range", "first_slice_contextual_literals"]
_ADD: Final = "PacketSpanLayout.packet_usize_add_no_overflow"


def _match(actual: object, expected: object, field: str) -> None:
    """Preserve the distinction between booleans, integer positions and floats."""
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"Q25at {field} differs")


def _location(source: bytes, start: int) -> dict[str, int]:
    return {"source_line": source.count(b"\n", 0, start) + 1, "source_column": start - source.rfind(b"\n", 0, start)}


def packet_additions(core: Record, source: bytes, *, reconstruct: bool) -> list[Record]:
    # The checksum loop has one proof per possible payload byte. Each subsequent
    # length comparison needs a single sum. Recover positions from the parsed
    # read and comparison spans, independently of either lowering's site list.
    limit: object = core["checksum_program"]["limit"]
    if type(limit) is not int or limit != 4:
        raise ValueError("Q25at checksum proof count differs from the four-byte payload bound")
    sites = (
        (core["checksum_sites"][3], "ComputePacketChecksum", "i", limit),
        (core["length_sites"][3], "PrepareAndValidatePacket", "payloadLen", 1),
        (core["length_sites"][4], "PrepareAndValidatePacket", "payloadLen", 1),
    )
    lowered_c = b""
    if reconstruct:
        raw = core["lowered_c_hex"]
        lowered_c = bytes.fromhex(raw)
        if (not lowered_c or lowered_c.hex() != raw
                or hashlib.sha256(lowered_c).hexdigest() != core["source_package"]["lowered_c_sha256"]):
            raise ValueError("Q25at packet C bytes differ from the source package")
    offset = cursor = 0
    additions: list[Record] = []
    projection: list[Record] = []
    for index, (window, declaration, rhs, count) in enumerate(sites):
        lo, hi = window["span"]
        expression = f"4 + {rhs}".encode()
        start = source.index(expression, lo, hi)
        end = start + len(expression)
        shared = {"declaration": declaration, "span": [start, end], "width": "usize"}
        emitted = f"(4UL + {rhs})"
        projected: dict[str, Any] = {
            **shared, "operator": "+", "site_index": index, "lowered_c_tag": index + 1,
            "operand_width_bits": 64, "guard_discharged": True, "c_expression": emitted,
        }
        operands = [[start, start + 1], [end - len(rhs), end]]
        theorems = [f"HoldFast_HoldFast_FirstSlice.holdfast_word_{start}_{end}_{i}" for i in range(offset, offset + count)]
        if reconstruct:
            # Both length checks use the same text. Consume their C occurrences in source order.
            location = lowered_c.index(emitted.encode(), cursor)
            cursor = location + len(emitted)
            projected.update(operand_spans=operands, guard_theorems=theorems, c_span=[location, cursor])
        additions.append({**shared, "kind": "binary", "operation": "+", "c_expression": emitted,
                          "operand_spans": operands, "guard_theorems": theorems})
        projection.append(projected)
        offset += count
    _match(core["guarded_usize_add_sites"], projection, "projected addition")
    return additions


def _packet_guards(example: Record, core: Record, lowering: Record, source: bytes, *, reconstruct: bool) -> int:
    additions = [op for op in lowering["integer_arithmetic_and_literals"] if op["operation"] == "+"]
    expected = packet_additions(core, source, reconstruct=reconstruct)
    for guard, lowered, op, site in zip(
        example["partial_word_guards"], lowering["partial_word_guards"], additions, expected, strict=True,
    ):
        _match(op, {k: v for k, v in site.items() if k != "guard_theorems"}, "addition operand spans or emitted primitive")
        _match(lowered, site, "guard theorem assignment")
        shared = {key: site[key] for key in ("declaration", "span", "width")}
        start = site["span"][0]
        _match({k: v for k, v in guard.items() if k not in ("c_start_line", "c_end_line")}, {
            **shared, **_location(source, start), "operator": "+", "guard_proved": True,
            "rocq_theorem": _ADD, "c_primitive": _ADD, "guard_obligation": "representable_sum_in_range",
        }, "frontend addition")
        first, last = guard["c_start_line"], guard["c_end_line"]
        if type(first) is not int or type(last) is not int or not 0 < first <= last:
            raise ValueError("Q25at invalid C interval")
    return sum(len(site["guard_theorems"]) for site in expected)


def _packet(example: Record, core: Record, qualification: Record, *, reconstruct: bool) -> dict[str, int]:
    lowering = qualification["lowering_provenance"]
    source = bytes.fromhex(core["packet_file"]["source_hex"])
    package = example["source_package"]
    for key in ("source_sha256", "syntax_sha256"):
        _match(package[key], lowering[key], f"packet {key}")
    if "packet_usize_add_no_overflow" not in qualification["packet_span_layout"]["theorems"]:
        raise ValueError("Q25at missing packet arithmetic layout theorem")
    erased = []
    for row in core["packet_file"]["declarations"]:
        start, end = row["span"]
        kind = source[start:end].split(None, 2)[1]
        if kind in (b"definition", b"theorem"):
            erased.append({"span": row["span"], "declaration": row["name"],
                           "kind": kind.decode("ascii"), **_location(source, start)})
    _match(example["erased_proof_sites"], erased, "erased packet declarations")
    signatures = example["executable_signatures"]
    _match([item["name"] for item in signatures], [
        "WritePacket8", "PrepareSliceHeader", "CopyPacketToDst", "ComputePacketChecksum", "PrepareAndValidatePacket",
    ], "frontend executable inventory")
    _match([item for item in signatures if item["name"] != "PrepareSliceHeader"],
           lowering["executable_signatures"], "packet executable signatures")
    calls = lowering["resolved_calls"]
    _match([call["callee"] for call in calls], ["ComputePacketChecksum", "CopyPacketToDst"], "packet calls")
    for call in calls:
        name = call["callee"]
        statement = core["helper_call_statements"][name]
        start, stop = statement["span"]
        declaration = core["declaration_headers"][name]["span"][0]
        body_end = core["helper_bodies"][name]["span"][1]
        _match(call, {
            "caller": "PrepareAndValidatePacket", "callee": name, "callee_span": [declaration, body_end],
            "span": [source.index(name.encode(), start, stop), stop - 1],
        }, "packet helper resolution")
    transfer = []
    for path in core["return_paths"]:
        success = path["exit"] == "ValidatedPacket"
        transfer.append({
            "span": path["span"], "exit": path["exit"], "outcome": "Ok" if success else "Err",
            "observed_inputs": ["dst"] if success else [], "local_loans_closed": True,
            "dst_restored_on_err": not success, "returned_view_region": "'dst" if success else None,
        })
    _match(core["loan_disposal_summary"], transfer, "exit loan restoration")
    _match(lowering["packet_return_paths"],
           [{key: row[key] for key in ("span", "outcome", "observed_inputs")} for row in transfer],
           "lowered return authority")
    proofs = _packet_guards(example, core, lowering, source, reconstruct=reconstruct)
    return {"erased_declarations": len(erased), "guard_theorems": proofs,
            "guarded_additions": len(example["partial_word_guards"]), "loan_exits": len(transfer)}


# The mapping distinguishes the synchronous shift wrapper from the operation
# receipt's primitive. Both must carry the same checked shift law and source site.
_COPY_OPERATIONS: Final = {
    "u32.CheckedShiftRight": ("ShiftRight", "u32", "shift_count_lt_width", "holdfast_sync_shiftright_u32",
                              "holdfast_checkedshiftright_u32", "RuntimePrimitives.checked_shift_sound"),
    "u32.WrappingShiftLeft": ("ShiftLeft", "u32", "shift_count_lt_width_and_in_range", "holdfast_wrappingshiftleft_u32",
                             "holdfast_wrappingshiftleft_u32", "RuntimePrimitives.wrapping_in_range"),
    "usize": ("*", "usize", "representable_product_in_range", "unsigned long",
              "unsigned long", "RuntimePrimitives.wrapping_in_range"),
    _ADD: ("+", "usize", "representable_sum_in_range", _ADD, _ADD, _ADD),
}


def _copy(example: Record, lowered: Record) -> int:
    for key in ("module", "source_sha256", "syntax_sha256", "gallina_sha256"):
        _match(example["source_package"][key], lowered[key], f"copy source package {key}")
    for key in ("lowered_c_sha256", "source_map_sha256", "erased_proof_sites", "executable_signatures", "resolved_calls"):
        _match(example[key], lowered[key], f"copy lowering {key}")
    sites = [row for row in lowered["operation_receipts"] if row["holdfast_op"] in _COPY_OPERATIONS]
    _match(sorted({row["holdfast_op"] for row in sites}), sorted(_COPY_OPERATIONS), "copy operation families")
    expected = []
    for site in sites:
        operator, width, obligation, primitive, symbol, theorem = _COPY_OPERATIONS[site["holdfast_op"]]
        _match((site["rocq_theorem"], site["c_symbol"]), (theorem, symbol), "copy primitive or theorem")
        expected.append({
            **{key: site[key] for key in ("span", "source_line", "source_column", "c_start_line", "c_end_line", "declaration")},
            "c_primitive": primitive, "guard_obligation": obligation, "guard_proved": True,
            "operator": operator, "rocq_theorem": theorem, "width": width,
        })
    _match(example["partial_word_guards"], expected, "copy guarded operations")
    return len(expected)


def _execution(record: Record, compiler: str) -> None:
    run = record["execution"]
    _match(run["module"], record["module"], "execution module")
    output = run["stdout"]
    expected = {"returncode": 0, "stdout": output, "stdout_sha256": hashlib.sha256(output.encode()).hexdigest()}
    _match(run["optimizations"], {"-O0": expected, "-O2": expected}, "native optimized executions")
    target = run["compcert_sail"]
    _match((target["ccomp"], target["available"], target["exit_code"]), (compiler, True, 0), "target execution")


def _verify(report: Record, producer: Record, handoff: Record, packet: Record, copy: Record) -> dict[str, object]:
    live = handoff["local_producers"]["Q25at"]["live_check"]
    pending = report["pending_external_producers"]
    _match(sorted(pending), ["Q25am", "Q25an", "Q25ao", "Q25aq"], "pending external obligations")
    _match({key: value for key, value in producer.items() if key != "report_sha256"},
           {**live, "theorems": _THEOREMS, "pending_external_producers": pending}, "live comparison")
    _match([report["schema"], report["item"], report["accepted"], report["rocq_verified"], report["axioms"]],
           [1, "Q25at", True, True, []], "replay status")
    _match(report["theorems"], _THEOREMS, "frontend laws")
    _match(live["rocq_theorems"], _THEOREMS, "live frontend laws")
    _match([r["name"] for r in report["negative_controls"]], _CONTROLS, "frontend refusals")
    _match(live["negative_controls"], _CONTROLS, "live frontend refusals")
    _match(live["proof_erasure_verified"], True, "proof erasure")
    _match(live["axioms"], [], "frontend axioms")
    examples = report["examples"]
    paths = ("examples/first_slice.hf", "examples/copy_service.hf", "examples/word_count.hf")
    _match(live["example_sources"], {path: handoff["source_closure"][path] for path in paths}, "example sources")
    for example, path, module in zip(examples, paths, ("HoldFast.FirstSlice", "Examples.CopyService", "Examples.WordCount"),
                                     strict=True):
        _match(example["module"], module, "example module")
        _match(example["source_package"]["source_sha256"], live["example_sources"][path], "example digest")
        _match(example["c11_lowering_applicable"], module != "Examples.WordCount", "example C coverage")
        _match(example["pending_external_producers"], pending, "example obligations")
        # The bounded frontend theorem audit does not replay each example's own proofs.
        _match((example["rocq_verified"], example["axioms"]), (False, []), "example proof scope")
    pairs = report["equivalence_pairs"]
    _match([pair["name"] for pair in pairs], _PAIRS, "literal equivalence examples")
    _match(live["equivalence_pairs"], _PAIRS, "live literal examples")
    project = holdfast_handoff_census.handoff_project(handoff["git_revision"])
    compiler = handoff[f"{project}_tools"]["ccomp"]["path"]
    for pair in pairs:
        _match((pair["c11_byte_identical"], pair["gallina_equivalent"]), (True, True), "literal equivalence")
        _execution(pair, compiler)
    _match(pairs[1]["lowered_c_sha256"], examples[0]["lowered_c_sha256"], "contextual packet lowering")
    _match(pairs[1]["contextual_literal_count"], examples[0]["source_package"]["contextual_literal_count"],
           "contextual packet literal count")
    fixture = report["partial_word_fixture"]
    _execution(fixture, compiler)
    _match(live["partial_word_operators"], _OPERATORS, "live operator coverage")
    _match(fixture["covered_operators"], _OPERATORS, "partial word coverage")
    guards = fixture["partial_word_guards"]
    _match(fixture["partial_word_guard_count"], len(guards), "guard count")
    _match(sorted({g["operator"] for g in guards}), _OPERATORS, "guarded operators")
    _match([g["guard_proved"] for g in guards], [True] * len(guards), "guard proofs")
    _match(fixture["proof_erasure_byte_identical"], True, "partial word erasure")
    return {
        "packet": _packet(examples[0], live["packet_source_core"]["core"], packet,
                          reconstruct=holdfast_handoff_census.requires_packet_reconstruction(handoff["git_revision"])),
        "copy_guarded_operations": _copy(examples[1], copy["source_example"]["lowered_receipt"]),
        "frontend_theorems": len(_THEOREMS), "individual_example_proofs_replayed": False,
        "whole_frontend_correspondence": False, "production_admission": False,
    }


def verify(report: Record, producer: Record, handoff: Record, packet: Record, copy: Record) -> dict[str, object]:
    """Read the digest-bound Q25at, packet and copy reports without rerunning their producers."""
    try:
        return _verify(report, producer, handoff, packet, copy)
    except (AttributeError, IndexError, KeyError, TypeError, OverflowError) as error:
        raise ValueError(f"malformed Q25at frontend evidence: {error}") from error
