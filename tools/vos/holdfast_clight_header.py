# SPDX-License-Identifier: Apache-2.0
"""Check the packet header immediately before the [length conversion](holdfast_clight_decision.py#verify_decision)."""

from typing import Final

from vos import holdfast_handoff_census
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
        for name in ("PacketHeader.ml", "PacketClightHeader.v", "packet_clight_header.py"):
            path = f"tools/toolchain/{name}"
            _match(closure[path], holdfast_handoff_census.HEADER_SOURCES[path], f"header source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "header source closure")
        _match(report["producer_revision"], handoff["git_revision"], "header revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "header receipt")
        _match(report["clight_sha256"], digest_bytes(dump), "header dump")
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "header premises")
        previous = decision["decision"]
        shared = {k: v for k, v in previous.items() if k not in ("checked_modules", "context_axioms")}
        _match({k: v for k, v in report.items() if k not in ("internal_clight", "header")}, {
            **{k: v for k, v in decision.items() if k != "internal_clight"},
            "decision": shared, "scope": "holdfast-packet-clight-header", "premises": report["premises"],
        }, "header decision replay")

        internal = decision["internal_clight"]
        nodes, moves = _fragment(dump)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"], {
            **internal,
            "build": {**internal["build"], "observer_sha256": _OBSERVER, "instrumented_compiler_sha256": _BINARY},
            "header": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": [
                    "sequence_tree", "wrong_packet", "read_target", "length_index",
                    "checksum_index", "result_move", "flags_destination", "widening",
                ],
            },
        }, "header observations")
        _match(report["header"], {
            "proof_source_sha256": closure["tools/toolchain/PacketClightHeader.v"], "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightHeader.v": _UNIT}, "statement_sha256": _STATEMENTS,
            "theorem_assumptions": {
                "observed_header": [], "observed_header_moves": [],
                "header_operation_types": _ASSUMPTIONS, "header_memory": _ASSUMPTIONS,
                "header_execution": _CALL_ASSUMPTIONS, "header_to_decision": _CALL_ASSUMPTIONS,
            },
            "checked_modules": [*previous["checked_modules"], "PacketClightHeader"],
            "context_axioms": _CONTEXT, "nodes_sha256": digest, "additional_moves": moves,
            "checksum_as_flags_index_refused": True, "header_reads_proved": True, "length_widening_proved": True,
            "guard_execution_proved": False, "exit_blocks_proved": False, "external_call_laws_proved": False,
        }, "header execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight header: {error}") from error
