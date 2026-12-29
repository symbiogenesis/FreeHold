# SPDX-License-Identifier: Apache-2.0
"""Check the packet header immediately before the [length conversion](holdfast_clight_decision.py#verify_decision)."""

from typing import Final

from vos import holdfast_clight_instance, holdfast_handoff_census
from vos.holdfast_clight import (
    _ASSUMPTIONS,
    _CONTEXT,
    _READ,
    _VALIDATOR,
    Record,
    _canonical,
    _match,
    _registers,
    _temporary,
)
from vos.holdfast_clight_caller import _move
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_PREMISES: Final = "e0a70dbd29a6bbdee5f0310c6659f62c8bff8fec9adc46efc7077bc97cb6e98d"
_OBSERVER: Final = "7a568987b77ede963d9887a1563d26acc86226f0089a59e74afe217dfbe2ec22"
_BINARY: Final = "7616b17c1e80b990482b3537706a10324fdc9603e9dc6c03bc7937ac42349257"
_BINDING: Final = "a4cea9b6ebd4a992bba70d8a6ee3531a323e3fa99aa2f28609fedeb8fec506cc"
_UNIT: Final = "02dea06e6363550a22cc6fbb12671fd8b29e27e48243f69f4367baf820eed56c"
_STATEMENTS: Final = {
    "header_execution": "37416267100b0a260ceb9eabf859f8d1524546df8add1031f818d9cad6840902",
    "header_memory": "2c00e021e738e609fa206ecc853deec6f4d501c65ac8cf05b3d8a71734a5ed80",
    "header_operation_types": "4a388d9cbcfd6ffe16bcd0e81f29256ca33ee01e160724a8b38c1f7f044debd7",
    "header_to_decision": "e7336b45cf07042db2f82d2053221b22500ee318c1daf620129b0a0f1af60b47",
    "observed_header": "863e889b8d2ddb43b88992b4f526405864b4e008e2ad6f8dc222bb8254fc632f",
    "observed_header_moves": "cb67e1ce93a168f60d1d2708d08dbaac07f1821dda5a2b7243c40727710fe8e1",
}


_EXTENDED_PREMISES: Final = "5a9afc12fcf6b48255f92f2fbbc2c948ec026bd925a60156e528a85744fe1323"
_EXTENDED_OBSERVER: Final = "d166b8e9b069721168a89b5adc036cad193cd0ebcf334b78318384209ea576fa"
_EXTENDED_BINARY: Final = "7e6c997393adb0008a0fa30c73e5ddc439c0ed3ffb39a764c00dfb4f79827829"
_EXTENDED_UNIT: Final = "4e6fdb23a9232d868cbedccc9e0337b329e94fbca67e92c40ab6d93e22a08f97"
_EXTENDED_STATEMENTS: Final = {
    **_STATEMENTS,
    "header_to_decision": "022e60484a4c997d9f946d391c646d3d0e739a8237bb3ce5fc4dac2f09a15a40",
}
_EXTENDED_MODULES: Final = [
    "PacketClightGuards", "PacketClightHeader", "PacketClightDisjoint", "PacketClightFill", "PacketClightReject",
]
_SUCCESS_PREMISES: Final = "84518dbfa6ce94a245a7c5ab33b7c112bfbc81d06048ccd9f2995764856ef93d"
_SUCCESS_OBSERVER: Final = "d9cb5455780ebc32c55c6019c743c0e3c4512feb06a87531e2abd13fc4071311"
_SUCCESS_BINARY: Final = "af14af4956d226e3b7ce5cae980c56fba4cb7f00752d40443d30cac5a7a2710d"
_SUCCESS_UNIT: Final = "0a7919622b25cbab5a68dadd1d70b93ba6c50c53617671b703394036f59b17ad"
_SUCCESS_STATEMENTS: Final = {
    **_EXTENDED_STATEMENTS,
    "header_to_decision": "d6579b098d96db77a1fdffe6c483818e61aa1bfafca4cfa5771f0ea7557457f0",
}
_SUCCESS_SECTIONS: Final = ("writer", "copy", "publication")
_SUCCESS_MODULES: Final = ("PacketClightWrite", "PacketClightCopy", "PacketClightPublish")


def _fragment(dump: bytes) -> tuple[list[str], list[Record]]:
    """Match the printed calls and reconstruct their typed observer operands in register order."""
    text = dump.decode("ascii")
    registers = _registers(text)
    nodes = [f"PrepareAndValidatePacket#{_VALIDATOR} compartment#48 default locals 0"]
    moves: list[Record] = []
    lines: list[str] = []

    def move(number: int, source: str, operand: str, declared: str, ty: str) -> str:
        name = _temporary(_VALIDATOR, number)
        atom, actual = registers[name]
        _match(actual, declared, "header register type")
        operation = _move(number, "I32" if ty == "u8" else "Cap", function=_VALIDATOR)
        token = operation["token"]
        result = f"{name[1:]}#{atom}:{ty}"
        lines.append(f'{name} = builtin builtin "{token}"(${source});')
        nodes.append(f"move {result} {token} {operand}")
        moves.append(operation)
        return result

    for index, (field, atom) in enumerate((("magic", 82), ("rawLen", 78), ("expectedChecksum", 83), ("flags", 84))):
        first = 32 + 3 * index
        result = 123 + index
        nodes.extend(["seq"] * 4)
        backing = move(first, "backing", "backing#43:*u8", "unsigned char *", "*u8")
        packet = move(first + 1, "pkt", "pkt#64:*struct#1", "struct holdfast_span_byte *", "*struct#1")
        lines.append(f"${result} = holdfast_span_read ({_temporary(_VALIDATOR, first)}, "
                     f"{_temporary(_VALIDATOR, first + 1)}, {index}LLU);")
        nodes.extend([f"call ${result}#{result}:u8 holdfast_span_read#{_READ} "
                      f"u8(*u8,*struct#1,u64) {backing} {packet} {index}:u64", "seq"])
        byte = move(first + 2, str(result), f"${result}#{result}:u8", "unsigned char", "u8")
        lines.append(f"${field} = (unsigned char) {_temporary(_VALIDATOR, first + 2)};")
        nodes.append(f"set {field}#{atom}:u8 cast:u8({byte})")
    nodes.append("before payloadLen#74:u64")
    lines.extend(['$__vos_typed_94_44_result = builtin builtin "__vos_typed_94_44"($rawLen);',
                  "$payloadLen = (unsigned long long) $__vos_typed_94_44_result;"])
    _match(" ".join(text.split()).count(" ".join(lines)), 1, "header read sequence")
    return nodes, moves


def verify_header(report: Record, decision: Record, handoff: Record, dump: bytes) -> None:
    """Require the same validator, receipt and decision under the extended joint kernel check."""
    try:
        closure = handoff["source_closure"]
        revision = handoff["git_revision"]
        extended = holdfast_handoff_census.requires_rejections(revision)
        covered = holdfast_handoff_census.requires_operation_coverage(revision)
        success = holdfast_handoff_census.requires_packet_success(revision)
        instance = holdfast_handoff_census.requires_packet_instance(revision)
        sources = holdfast_handoff_census.HEADER_SOURCES
        names = ["PacketHeader.ml", "PacketClightHeader.v", "packet_clight_header.py"]
        if extended:
            sources = holdfast_handoff_census.REJECTION_SOURCES
            names.extend(["PacketDisjoint.ml", "PacketFill.ml", "PacketReject.ml", "PacketClightLink.v",
                          "packet_clight_binding.py", "packet_clight_representation.py"])
            for unit in ("Guards", "Disjoint", "Fill", "Reject"):
                names.extend((f"PacketClight{unit}.v", f"packet_clight_{unit.lower()}.py"))
        if covered:
            sources = holdfast_handoff_census.COVERAGE_SOURCES
            names.extend(["PacketClightCoverage.v", "packet_clight_coverage.py", "packet_clight_sites.py"])
        if success:
            sources = holdfast_handoff_census.PACKET_SUCCESS_SOURCES
        if instance:
            sources = holdfast_handoff_census.PACKET_INSTANCE_SOURCES
            names.extend(holdfast_clight_instance.SOURCES)
        if holdfast_handoff_census.requires_packet_execution(revision):
            sources = holdfast_handoff_census.PACKET_EXECUTION_SOURCES
        if holdfast_handoff_census.requires_packet_roundtrip(revision):
            sources = holdfast_handoff_census.ROUNDTRIP_SOURCES
        for name in names:
            path = f"tools/toolchain/{name}"
            _match(closure[path], sources[path], f"header source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "header source closure")
        _match(report["producer_revision"], revision, "header revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "header receipt")
        _match(report["clight_sha256"], digest_bytes(dump), "header dump")
        premises = _EXTENDED_PREMISES if extended else _PREMISES
        if success:
            premises = _SUCCESS_PREMISES
        if instance:
            premises = holdfast_clight_instance.PREMISES
        _match(digest_bytes(_canonical(report["premises"])), premises, "header premises")
        additions = ("guards", "disjoint", "fill", "rejections") if extended else ()
        if success:
            additions += _SUCCESS_SECTIONS
        sections = {"internal_clight", "header", *additions}
        if covered:
            sections.add("operation_coverage")
        scope = "holdfast-packet-clight-header"
        if instance:
            scope = "holdfast-packet-clight-instance"
            sections.update(("operation_model", "entry", "program", "instance"))
            decision = holdfast_clight_instance.specialize(decision)
        previous = decision["decision"]
        shared = {k: v for k, v in previous.items() if k not in ("checked_modules", "context_axioms")}
        _match({k: v for k, v in report.items() if k not in sections}, {
            **{k: v for k, v in decision.items() if k != "internal_clight"},
            "decision": shared, "scope": scope, "premises": report["premises"],
        }, "header decision replay")

        internal = decision["internal_clight"]
        nodes, moves = _fragment(dump)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        observer = _EXTENDED_OBSERVER if extended else _OBSERVER
        binary = _EXTENDED_BINARY if extended else _BINARY
        if success:
            observer, binary = _SUCCESS_OBSERVER, _SUCCESS_BINARY
        if instance:
            observer, binary = holdfast_clight_instance.OBSERVER, holdfast_clight_instance.BINARY
        _match({k: v for k, v in report["internal_clight"].items() if k not in additions}, {
            **internal,
            "build": {
                **internal["build"], "observer_sha256": observer, "instrumented_compiler_sha256": binary,
            },
            "header": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": [
                    "sequence_tree", "wrong_packet", "read_target", "length_index",
                    "checksum_index", "result_move", "flags_destination", "widening",
                ],
            },
        }, "header observations")
        modules = _EXTENDED_MODULES if extended else ["PacketClightHeader"]
        if success:
            modules = [*modules, *_SUCCESS_MODULES]
        if covered:
            modules = [*modules, "PacketClightCoverage"]
        if instance:
            modules = [*modules, *holdfast_clight_instance.MODULES]
        unit = _EXTENDED_UNIT if extended else _UNIT
        statements = _EXTENDED_STATEMENTS if extended else _STATEMENTS
        if success:
            unit, statements = _SUCCESS_UNIT, _SUCCESS_STATEMENTS
        _match(report["header"], {
            "proof_source_sha256": closure["tools/toolchain/PacketClightHeader.v"], "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightHeader.v": unit},
            "statement_sha256": statements,
            "theorem_assumptions": holdfast_clight_instance.assumptions(handoff, {
                "observed_header": [], "observed_header_moves": [],
                "header_operation_types": _ASSUMPTIONS, "header_memory": _ASSUMPTIONS,
                "header_execution": _CALL_ASSUMPTIONS, "header_to_decision": _CALL_ASSUMPTIONS,
            }),
            "checked_modules": [*previous["checked_modules"], *modules],
            "context_axioms": holdfast_clight_instance.CONTEXT if instance else _CONTEXT,
            "nodes_sha256": digest, "additional_moves": moves,
            "checksum_as_flags_index_refused": True, "header_reads_proved": True, "length_widening_proved": True,
            "guard_execution_proved": extended, "exit_blocks_proved": False, "external_call_laws_proved": False,
        }, "header execution")
        if extended:
            from vos import holdfast_clight_framing, holdfast_clight_reject

            holdfast_clight_framing.verify_framing(report, handoff, dump)
            holdfast_clight_reject.verify_rejections(report, handoff, dump)
        if success:
            from vos import holdfast_clight_success

            holdfast_clight_success.verify_success(report, handoff, dump)
        if covered:
            from vos import holdfast_clight_coverage

            holdfast_clight_coverage.verify_coverage(report, handoff, dump, success=success)
        if instance:
            holdfast_clight_instance.verify_instance(report, handoff, dump)
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight header: {error}") from error
