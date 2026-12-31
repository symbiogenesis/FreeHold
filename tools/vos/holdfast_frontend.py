# SPDX-License-Identifier: Apache-2.0
"""Cross-check the bounded frontend trial against both client lowerings."""

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Final, cast

from vos import holdfast_handoff_census
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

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
_WRAPPING: Final = "RuntimePrimitives.wrapping_in_range"
_PACKET_ADDITION: Final = {"holdfast_op": _ADD, "c_symbol": _ADD, "rocq_theorem": _ADD}
_RUNTIME_USIZE: Final = {"holdfast_op": "usize", "c_symbol": "unsigned long", "rocq_theorem": _WRAPPING}
_PARSER_INPUTS: Final = {
    "tools/opam/menhir.lock",
    *(f"tools/toolchain/{name}.py" for name in (
        "_isolated_worker", "atomic", "hashing", "jsonutil", "menhir_fork", "parser", "proofenv",
    )),
    *(f"tools/toolchain/parser/{name}" for name in ("ast.ml", "lexer.mll", "main.ml", "parser.mly")),
}


def _match(actual: object, expected: object, field: str) -> None:
    """Preserve the distinction between booleans, integer positions and floats."""
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"Q25at {field} differs")


def _location(source: bytes, start: int) -> dict[str, int]:
    return {"source_line": source.count(b"\n", 0, start) + 1, "source_column": start - source.rfind(b"\n", 0, start)}


def _digest(value: object) -> str:
    return digest_bytes(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def parser_inputs(*, native: bool) -> set[str]:
    """The native reader binds its loader and shared library inspection code too."""
    inputs = _PARSER_INPUTS.copy()
    if native:
        inputs.add("tools/toolchain/native_runtime.py")
    return inputs


def parser_runtime(packet: Record, closure: Record) -> tuple[str, str]:
    """Bind the packet parser to the runtime used by lowering and package locks."""
    parser = packet["parser"]
    native = holdfast_handoff_census.requires_packet_execution(packet["producer_revision"])
    inputs = parser["inputs"]
    if not isinstance(inputs, dict) or inputs.keys() != parser_inputs(native=native):
        raise ValueError("parser input inventory differs")
    for path, digest in inputs.items():
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or closure[path] != digest:
            raise ValueError(f"parser input differs: {path}")
    _match([parser["schema"], parser["scope"], parser["status"]],
           [2 if native else 1, "holdfast-syntax-only-development-parser", "built"], "parser build")
    tools = parser["toolchain"]
    binaries = tools["binary_sha256"]
    if (not isinstance(binaries, dict)
            or binaries.keys() != {"menhir", "ocamlc", "ocamllex", "ocamlopt" if native else "ocamlrun"}
            or not all(isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha) for sha in binaries.values())):
        raise ValueError("parser tool inventory differs")
    if not native:
        if "runtime_sha256" in parser or "ocamlopt" in tools:
            raise ValueError("unexpected native runtime for bytecode parser")
        return "ocamlrun", cast(str, binaries["ocamlrun"])
    runtime = parser.get("runtime_sha256")
    version = tools.get("ocamlopt")
    if (not isinstance(runtime, str) or not re.fullmatch("[0-9a-f]{64}", runtime)
            or "bytecode_interpreter" in tools or not isinstance(version, str)
            or not version or version != tools.get("ocamlc")):
        raise ValueError("invalid native parser runtime or compiler")
    _match(parser["commands"], [
        ["ocamlopt", "-c", "ast.ml"], [tools["menhir_executable"], "--strict", "--infer", "--explain", "parser.mly"],
        ["ocamllex", "lexer.mll"], *[["ocamlopt", "-c", src] for src in ("parser.mli", "parser.ml", "lexer.ml", "main.ml")],
        ["ocamlopt", "-o", "holdfast-parser", "ast.cmx", "parser.cmx", "lexer.cmx", "main.cmx"],
    ], "native parser commands")
    return "parser_runtime", runtime


def _producer(binding: Record, handoff: Record, packet: Record) -> None:
    """Rebuild the inspection compiler inventory from the committed pilot and its parser."""
    _match(packet["producer_revision"], handoff["git_revision"], "lowering revision")
    closure = handoff["source_closure"]
    tools = ("tools/opam/rocq.lock", "tools/opam/menhir.lock", "tools/pyproject.toml",
             "tools/uv.lock", "tools/toolchain/math_inspection.schema.json")
    dependencies = {path: closure[path] for path in tools}
    dependencies.update({
        path: digest for path, digest in closure.items()
        if path.startswith("tools/toolchain/parser/") or (path.startswith("tools/toolchain/") and path.endswith(".py"))
    })
    parser = packet["parser"]
    dependencies["holdfast-parser"] = parser["generated_sha256"]["holdfast-parser"]
    runtime, digest = parser_runtime(packet, closure)
    dependencies[runtime] = digest
    producer = binding["producer"]
    # The runtime digest includes the Python shared library, outside the packet inventory.
    if not re.fullmatch("[a-f0-9]{64}", producer["interpreter_sha256"]):
        raise ValueError("Q25at malformed inspection runtime digest")
    expected = {
        "name": "holdfast-mathematical-elaboration", "stage": "mathematical-elaboration",
        "dependencies": dependencies, "python": packet["execution_inputs"]["python_version"],
        "implementation": "cpython", "interpreter_sha256": producer["interpreter_sha256"],
    }
    _match(producer, {**expected, "version": _digest(expected)}, "lowering producer")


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


def _guard(site: Record, source: bytes, operation: Record) -> dict[str, object]:
    return {
        "declaration": site["declaration"], "span": site["span"], "width": site["width"],
        **_location(source, site["span"][0]), "operator": "+", "guard_proved": True,
        "rocq_theorem": operation["rocq_theorem"], "c_primitive": operation["c_symbol"],
        "guard_obligation": "representable_sum_in_range",
    }


def _packet_guards(example: Record, core: Record, lowering: Record, source: bytes, *,
                   reconstruct: bool, runtime_arithmetic: bool) -> int:
    additions = [op for op in lowering["integer_arithmetic_and_literals"] if op["operation"] == "+"]
    expected = packet_additions(core, source, reconstruct=reconstruct)
    operation = _RUNTIME_USIZE if runtime_arithmetic else _PACKET_ADDITION
    for guard, lowered, op, site in zip(
        example["partial_word_guards"], lowering["partial_word_guards"], additions, expected, strict=True,
    ):
        _match(op, {k: v for k, v in site.items() if k != "guard_theorems"}, "addition operand spans or emitted primitive")
        _match(lowered, site, "guard theorem assignment")
        _match({k: v for k, v in guard.items() if k not in ("c_start_line", "c_end_line")},
               _guard(site, source, operation), "frontend addition")
        first, last = guard["c_start_line"], guard["c_end_line"]
        if type(first) is not int or type(last) is not int or not 0 < first <= last:
            raise ValueError("Q25at invalid C interval")
    return sum(len(site["guard_theorems"]) for site in expected)


def _guard_lines(lines: list[str], source: bytes, core: Record, guards: list[Record],
                 operations: list[Record], statements: list[Record], *, runtime_arithmetic: bool) -> list[int]:
    """Find each addition in the full synchronous C, including both uses of the same length expression."""
    sites = packet_additions(core, source, reconstruct=True)
    operation = _RUNTIME_USIZE if runtime_arithmetic else _PACKET_ADDITION
    additions = [op for op in operations if op["holdfast_op"] == operation["holdfast_op"]]
    _match((len(guards), len(additions)), (len(sites), len(sites)), "full addition inventory")
    ranges: list[tuple[int, int]] = []
    update = core["checksum_sites"][4]
    _match(update["operation"], "accumulator update", "checksum statement")
    length, = [step for step in core["steps"] if step["step"] == "StepCheckLength"]
    for site, guard, op in zip(sites, guards, additions, strict=True):
        lo, hi = site["span"]
        rule, span = ("write", update["span"]) if site["declaration"] == "ComputePacketChecksum" else ("branch", length["span"])
        owners = [s for s in statements if s["source_span"] == span]
        if len(owners) != 1 or not span[0] <= lo < hi <= span[1]:
            raise ValueError("Q25at missing or ambiguous addition statement")
        owner = owners[0]
        first, last = owner["c_start_line"], owner["c_end_line"]
        if type(first) is not int or type(last) is not int or not 1 <= first <= last <= len(lines):
            raise ValueError("Q25at invalid mapped addition lines")
        position = {"c_start_line": first, "c_end_line": last}
        _match(owner, {
            **position, **_location(source, span[0]), "source_span": span, "declaration": site["declaration"],
            "rule_family": rule,
        }, "mapped statement")
        _match(guard, {**_guard(site, source, operation), **position}, "mapped frontend guard")
        _match(op, {
            **position, **_location(source, lo), "span": [lo, hi], "declaration": site["declaration"],
            **operation,
        }, "mapped addition receipt")
        ranges.append((first, last))

    (read, end), (start, stop), destination = ranges
    _match((end, destination), (read, (start, stop)), "addition statement intervals")
    # The checksum map points at the accumulator update. Its enclosing loop
    # supplies the index and guard. Both length sums map to the whole branch.
    _match(lines[read - 3:read], [
        "for (i = 0UL; i < 4UL; i += 1) {", "if (((i) < (payloadLen))) {",
        "acc = (unsigned char)((unsigned int)(acc) ^ (unsigned int)(holdfast_span_read(backing, pkt, (unsigned long)((4UL) + (i)))));",
    ], "checksum read in full C")
    branch = lines[start - 1:stop]
    expected = ["hf_tmp_4 = ((payloadLen) > (4UL));"]
    uses = [read]
    for temp, descriptor in ((3, "pkt"), (5, "dst")):
        flag = temp + 1
        expected.append(f"if (!hf_tmp_{flag}) {{")
        uses.append(start + len(expected))
        expected.extend([
            f"hf_tmp_{temp} = (unsigned long)((4UL) + (payloadLen));",
            f"hf_tmp_{flag} = ((hf_tmp_{temp}) > ({descriptor}->length));", "}",
        ])
        if descriptor == "pkt":
            expected.append("hf_tmp_6 = hf_tmp_4;")
    expected.extend([
        "if (hf_tmp_6) {", "out->is_ok = 0;", "out->err = HF_TAG_ValidationError_LengthOutOfBounds;",
        "{ struct holdfast_ValidatedPacket _hf_zero = {0}; out->ok = _hf_zero; }", "return;", "}",
    ])
    _match(branch, expected, "length checks in full C")
    return uses


def verify_lowering(frontend: Record, snapshot: bytes, emitted: bytes, handoff: Record, packet: Record) -> dict[str, object]:
    """Bind the full synchronous packet lowering to the authored sites and Q25at guard report."""
    if max(len(snapshot), len(emitted)) > 4 * 1024 * 1024:
        raise ValueError("Q25at lowering inspection exceeds the producer limit")
    try:
        doc = json.loads(snapshot.decode("utf-8"), object_pairs_hook=unique_object)
        binding = doc["binding"]
        digest = binding.pop("snapshot_sha256")
        _match(_digest(doc), digest, "lowering snapshot digest")
        _match([doc["schema"], doc["view"], doc["status"], doc["complete"], doc["receipt"]["schema"]],
               [2, "lowering", "checked", True, 1], "lowering status")
        _match([binding["view"], binding["configuration"], binding["target"], binding["coordinate_unit"]],
               ["lowering", "sync-lowering-v1", "c11-clight", "utf8-byte"], "lowering profile")
        _producer(binding, handoff, packet)
        example = frontend["examples"][0]
        package = example["source_package"]
        live = handoff["local_producers"]["Q25at"]["live_check"]
        core = live["packet_source_core"]["core"]
        source = bytes.fromhex(core["packet_file"]["source_hex"])
        _match(digest_bytes(source), handoff["source_closure"]["examples/first_slice.hf"], "packet source")
        lines = [line.strip() for line in emitted.decode("utf-8").splitlines()]
        _match((doc["source_line_count"], doc["c_line_count"]), (len(source.splitlines()), len(lines)), "line counts")
        statements = doc["source_map"]
        identities = {
            "module": "HoldFast.FirstSlice", "source_sha256": digest_bytes(source),
            "syntax_sha256": package["syntax_sha256"], "gallina_sha256": package["gallina_sha256"],
            "lowered_c_sha256": digest_bytes(emitted), "source_map_sha256": _digest(statements),
        }
        receipt = doc["receipt"]
        for owner in (doc, binding, receipt, {**package, **example}):
            _match({key: owner[key] for key in identities}, identities, "full lowering identity")
        projection = {key: example[key] for key in (
            "executable_signatures", "resolved_calls", "erased_proof_sites", "pending_external_producers",
        )}
        _match({key: receipt[key] for key in projection}, projection, "full lowering receipt")
        operations = receipt["operation_receipts"]
        _match(doc["lowering"], {
            **projection, "operation_receipts": operations,
            "pending_external_producers_sha256": _digest(projection["pending_external_producers"]),
        }, "lowering inspection projection")
        uses = _guard_lines(lines, source, core, example["partial_word_guards"], operations, statements,
                            runtime_arithmetic=holdfast_handoff_census.requires_packet_success(handoff["git_revision"]))
        return {
            "source_map_entries": len(statements), "operation_receipts": len(operations),
            "guarded_additions": len(uses), "guard_lines": uses, "production_admission": False,
        }
    except (AttributeError, IndexError, KeyError, OverflowError, RecursionError, TypeError) as error:
        raise ValueError(f"malformed Q25at lowering snapshot: {error}") from error


def _packet(example: Record, core: Record, qualification: Record, *, reconstruct: bool,
            runtime_arithmetic: bool) -> dict[str, int]:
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
    proofs = _packet_guards(example, core, lowering, source, reconstruct=reconstruct,
                            runtime_arithmetic=runtime_arithmetic)
    return {"erased_declarations": len(erased), "guard_theorems": proofs,
            "guarded_additions": len(example["partial_word_guards"]), "loan_exits": len(transfer)}


# The mapping distinguishes the synchronous shift wrapper from the operation
# receipt's primitive. Both must carry the same checked shift law and source site.
_COPY_SHIFT_RIGHT: Final = "u32.CheckedShiftRight"
_COPY_OPERATIONS: Final = {
    _COPY_SHIFT_RIGHT: ("ShiftRight", "u32", "shift_count_lt_width", "holdfast_sync_shiftright_u32",
                        "holdfast_checkedshiftright_u32", "RuntimePrimitives.checked_shift_sound"),
    "u32.WrappingShiftLeft": ("ShiftLeft", "u32", "shift_count_lt_width_and_in_range", "holdfast_wrappingshiftleft_u32",
                              "holdfast_wrappingshiftleft_u32", _WRAPPING),
    "usize": ("*", "usize", "representable_product_in_range", "unsigned long",
              "unsigned long", _WRAPPING),
    _ADD: ("+", "usize", "representable_sum_in_range", _ADD, _ADD, _ADD),
}
# The synchronous receipt now uses the same primitive for both operators.
# Keep their distinct proof obligations tied to the reviewed copy source spans.
_COPY_ARITHMETIC: Final = {
    (6513, 6546): "*", (7704, 7737): "*", (8808, 8841): "*", (8862, 8896): "*",
    (9498, 9514): "+", (9544, 9560): "+", (10252, 10285): "*", (10538, 10554): "+",
    (12008, 12041): "*", (12062, 12096): "*", (12231, 12247): "+", (12937, 12953): "+", (12985, 13001): "+",
}


def copy_position(offset: int) -> tuple[int, int]:
    """Map each original byte boundary past the two postconditions and count inserted lines."""
    # RingOccupancy adds two lines. InitGeneration adds one more.
    if offset >= 5582:
        return offset + 253, 3
    if offset >= 1152:
        return offset + 145, 2
    return offset, 0


def _copy(example: Record, lowered: Record, *, runtime_arithmetic: bool) -> int:
    for key in ("module", "source_sha256", "syntax_sha256", "gallina_sha256"):
        _match(example["source_package"][key], lowered[key], f"copy source package {key}")
    for key in ("lowered_c_sha256", "source_map_sha256", "erased_proof_sites", "executable_signatures", "resolved_calls"):
        _match(example[key], lowered[key], f"copy lowering {key}")
    sites = [row for row in lowered["operation_receipts"] if row["holdfast_op"] in _COPY_OPERATIONS]
    families = _COPY_OPERATIONS.keys() - {_ADD} if runtime_arithmetic else _COPY_OPERATIONS.keys()
    _match(sorted({row["holdfast_op"] for row in sites}), sorted(families), "copy operation families")
    arithmetic = _COPY_ARITHMETIC
    if lowered["source_sha256"] == holdfast_handoff_census.SCHEDULE_SOURCES["examples/copy_service.hf"]:
        arithmetic = {(copy_position(start)[0], copy_position(end)[0]): op
                      for (start, end), op in _COPY_ARITHMETIC.items()}
    if runtime_arithmetic:
        _match([row["span"] for row in sites if row["holdfast_op"] == "usize"],
               [list(span) for span in arithmetic], "copy arithmetic inventory")
    expected = []
    for site in sites:
        operation = site["holdfast_op"]
        operator, width, obligation, primitive, symbol, theorem = _COPY_OPERATIONS[operation]
        if runtime_arithmetic and operation == _COPY_SHIFT_RIGHT:
            symbol = primitive
        if runtime_arithmetic and operation == "usize":
            operator = arithmetic[tuple(site["span"])]
            if operator == "+":
                obligation = "representable_sum_in_range"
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
    revision = handoff["git_revision"]
    runtime_arithmetic = holdfast_handoff_census.requires_packet_success(revision)
    return {
        "packet": _packet(examples[0], live["packet_source_core"]["core"], packet,
                          reconstruct=holdfast_handoff_census.requires_packet_reconstruction(revision),
                          runtime_arithmetic=runtime_arithmetic),
        "copy_guarded_operations": _copy(examples[1], copy["source_example"]["lowered_receipt"],
                                         runtime_arithmetic=runtime_arithmetic),
        "frontend_theorems": len(_THEOREMS), "individual_example_proofs_replayed": False,
        "whole_frontend_correspondence": False, "production_admission": False,
    }


def verify(report: Record, producer: Record, handoff: Record, packet: Record, copy: Record) -> dict[str, object]:
    """Read the digest-bound Q25at, packet and copy reports without rerunning their producers."""
    try:
        return _verify(report, producer, handoff, packet, copy)
    except (AttributeError, IndexError, KeyError, TypeError, OverflowError) as error:
        raise ValueError(f"malformed Q25at frontend evidence: {error}") from error
