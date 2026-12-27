# SPDX-License-Identifier: Apache-2.0
"""Recover the framing, span comparison and zero fill on the [packet header path](holdfast_clight_header.py#verify_header)."""

from collections.abc import Callable
from typing import Final

from vos import holdfast_clight_instance, holdfast_handoff_census
from vos.holdfast_clight import (
    _ASSUMPTIONS,
    _DUMP,
    _VALIDATOR,
    Record,
    _match,
    _registers,
    _temporary,
)
from vos.holdfast_clight_caller import _POINTER, _move
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_DISJOINT: Final = 60
_FILL: Final = 55
_TYPES: Final = {
    "int": "i32", "unsigned char": "u8", "unsigned long long": "u64",
    "unsigned char *": "*u8", "unsigned long long *": "*u64", "struct holdfast_span_byte *": "*struct#1",
}
_DESTINATION: Final = "dst#61:*struct#1"
_PACKET: Final = "pkt#64:*struct#1"
_BACKING: Final = "backing#43:*u8"


class _Fragment:
    """Use Q39 declarations to recover the observer atoms and dispatch entries in statement order."""

    def __init__(self, registers: dict[str, tuple[int, str]], function: int) -> None:
        self.registers = registers
        self.function = function
        self.operations: list[Record] = []

    def value(self, index: int) -> str:
        name = _temporary(self.function, index)
        atom, declared = self.registers[name]
        return f"{name[1:]}#{atom}:{_TYPES[declared]}"

    def builtin(self, index: int, *args: str, guard: bool = False) -> str:
        name = _temporary(self.function, index)
        token = name[1:].removesuffix("_result")
        atom, declared = self.registers[name]
        result = _TYPES[declared]
        types = [arg.partition("(")[0].split(":")[1] for arg in args]
        if len(args) == 2:
            address_types = {"*u8": ["*u8", "i64"], "*u64": ["*struct#1", "i64"]}
            _match(types, address_types[result], "address calculation")
            self.operations.append({"token": token, "primitive": "Advance", "operation": {"name": "advance"}})
        elif types == ["*u64"]:
            _match(result, "u64", "descriptor field")
            self.operations.append({
                "token": token, "primitive": "Load64",
                "operation": {"name": "load", "payload_kind": "I64", "width": 8, "extension": "none"},
            })
        else:
            _match(types, [result], "operand type")
            kind = "Cap" if result.startswith("*") else "I64" if result == "u64" else "I32"
            self.operations.append(_move(index, kind, function=self.function))
        if guard:
            return f"builtin {self.value(index)} {token} {' '.join(args)}"
        return f"builtin {atom} {token} {result}({','.join(types)}) {' '.join(args)}"

    def field(self, first: int, descriptor: str, offset: int, *, guard: bool = False) -> list[str]:
        return [
            "seq", "seq", self.builtin(first, descriptor, guard=guard),
            self.builtin(first + 1, self.value(first), f"{offset}:i64", guard=guard),
            self.builtin(first + 2, self.value(first + 1), guard=guard),
        ]


def _guards(fragment: _Fragment) -> list[str]:
    value = fragment.value

    def move(number: int, source: str) -> str:
        return fragment.builtin(number, source, guard=True)

    def reject(number: int) -> list[str]:
        atom = fragment.registers[_temporary(_VALIDATOR, number)][0]
        return [f"if {value(number)}", f"reject {atom}", "skip"]

    framing = [
        "seq", "seq", *fragment.field(1, _DESTINATION, 16, guard=True),
        f"set holdfast_eval_0#80:u64 {value(3)}", "seq", "seq", move(4, "holdfast_eval_0#80:u64"),
        f"set holdfast_eval_2#87:i32 lt:i32({value(4)},8:u64)",
        "seq", "seq", move(5, "holdfast_eval_2#87:i32"), f"if not:i32({value(5)})",
        "seq", "seq", *fragment.field(6, _PACKET, 16, guard=True), f"set holdfast_eval_1#86:u64 {value(8)}",
        "seq", move(9, "holdfast_eval_1#86:u64"), f"set holdfast_eval_2#87:i32 lt:i32({value(9)},4:u64)", "skip",
        "seq", "seq", "seq", move(10, "holdfast_eval_2#87:i32"), f"if {value(10)}", "set $121#121:i32 1:i32",
        "seq", "seq", "seq", move(11, _DESTINATION), move(12, _PACKET),
        f"call $122#122:i32 holdfast_span_disjoint#{_DISJOINT} {value(11)} {value(12)}",
        "seq", move(13, "$122#122:i32"), f"set $121#121:i32 cast:i32(cast:bool(not:i32({value(13)})))",
        "seq", move(14, "$121#121:i32"), *reject(14), "framed",
    ]
    payload = "payloadLen#74:u64"
    header = [
        "seq", "seq", "seq", move(45, "magic#82:u8"), f"if ne:i32({value(45)},86:u32)", "set $127#127:i32 1:i32",
        "seq", move(46, "flags#84:u8"), f"set $127#127:i32 cast:i32(cast:bool(ne:i32({value(46)},1:u32)))",
        "seq", move(47, "$127#127:i32"), *reject(47),
        "seq", "seq", move(63, payload), f"set holdfast_eval_5#90:i32 gt:i32({value(63)},4:u64)",
    ]

    def extent(number: int, descriptor: str, offset: int) -> list[str]:
        total, length = (f"holdfast_eval_{i}#{85 + i}:u64" for i in (offset, offset + 1))
        failed = f"holdfast_eval_{offset + 2}#{87 + offset}:i32"
        return [
            "seq", "seq", move(number, failed), f"if not:i32({value(number)})",
            "seq", "seq", move(number + 1, payload), f"set {total} add:u64(4:u64,{value(number + 1)})",
            "seq", "seq", *fragment.field(number + 2, descriptor, 16, guard=True), f"set {length} {value(number + 4)}",
            "seq", "seq", move(number + 5, total), move(number + 6, length),
            f"set {failed} gt:i32({value(number + 5)},{value(number + 6)})", "skip",
        ]

    return [
        *framing, *header, *extent(64, _PACKET, 3),
        "seq", "seq", move(71, "holdfast_eval_5#90:i32"), f"set holdfast_eval_8#93:i32 {value(71)}",
        *extent(72, _DESTINATION, 6), "seq", "seq", move(79, "holdfast_eval_8#93:i32"), *reject(79), "decision",
    ]


def _disjoint(fragment: _Fragment) -> list[str]:
    value, field = fragment.value, fragment.field
    left, right = "a#58:*struct#1", "b#59:*struct#1"

    def fits(first: int, earlier: str, later: str) -> list[str]:
        # The first length may equal the gap. Both argument orders use unsigned subtraction.
        return [
            "seq", "seq", *field(first, earlier, 16), "seq", *field(first + 3, later, 8), *field(first + 6, earlier, 8),
            f"return le:i32({value(first + 2)},sub:u64({value(first + 5)},{value(first + 8)}))",
        ]

    return [
        f"holdfast_span_disjoint#{_DISJOINT} compartment#48 i32 default", f"parameters {left} {right}",
        "temporaries " + " ".join(value(i) for i in range(31, 0, -1)) + " $121#121:i32",
        "seq", "seq", "seq", *field(1, left, 16), f"if eq:i32({value(3)},0:u64)", "set 121 1:i32",
        "seq", *field(4, right, 16), f"set 121 cast:i32(cast:bool(eq:i32({value(6)},0:u64)))",
        "seq", fragment.builtin(7, "$121#121:i32"), f"if {value(7)}", "return 1:i32", "skip",
        "seq", "seq", "seq", *field(8, left, 8), *field(11, right, 8),
        f"if le:i32({value(10)},{value(13)})", *fits(14, left, right), "skip", *fits(23, right, left),
    ]


def _fill(fragment: _Fragment) -> list[str]:
    value, builtin = fragment.value, fragment.builtin
    index, span, offset, count, byte = "i#45:u64", "s#48:*struct#1", "off#53:u64", "count#54:u64", "val#51:u8"
    address = f"mul:i64(cast:i64(add:u64(add:u64({value(6)},{value(7)}),{value(8)})),1:i64)"
    # The store is a separate dispatch entry with no result. The two argument
    # moves belong to the validator, before all of the helper's operations.
    caller = _Fragment(fragment.registers, _VALIDATOR)
    call = [
        "framed", "seq", "seq", caller.builtin(30, _BACKING), caller.builtin(31, _DESTINATION),
        f"call holdfast_span_fill#{_FILL} void(*u8,*struct#1,u64,u64,u8) "
        f"{caller.value(30)} {caller.value(31)} 0:u64 8:u64 cast:u8(0:u32)", "header",
    ]
    fragment.operations.extend(caller.operations)
    store = f"__vos_typed_{_FILL}_11"
    body = [
        f"holdfast_span_fill#{_FILL} compartment#48 void default",
        f"parameters {_BACKING} {span} {offset} {count} {byte}",
        "temporaries " + " ".join(value(i) for i in range(12, 0, -1) if i != 11) + f" {index}",
        "seq", f"set {index} 0:u64", "loop", "seq", "seq", "seq", builtin(1, index), builtin(2, count),
        f"if lt:i32({value(1)},{value(2)})", "skip", "break",
        "seq", "seq", builtin(3, _BACKING), "seq", "seq", "seq", *fragment.field(4, span, 0),
        builtin(7, offset), builtin(8, index), builtin(9, value(3), address),
        "seq", builtin(10, byte), f"builtin - {store} void(*u8,u8) {value(9)} {value(10)}",
        "seq", builtin(12, index), f"set {index} add:u64({value(12)},1:i32)",
    ]
    fragment.operations.append({
        "token": store, "primitive": "Store8", "operation": {"name": "store", "payload_kind": "I32", "width": 1},
    })
    return [*body, *call]


_PROOFS: Final[dict[str, Record]] = {
    "guards": {
        "unit_sha256": {"PacketClightGuards.v": "9f95758fed9120f52fcdfd92b521206896714eb0d70ba6e16f0dd4ad8b95feb2"},
        "binding_sha256": "ba2c00245bdbdb8f3cea794edc20685258996db9b3c32610b5906cb17bcee90e",
        "statement_sha256": {
            "framing_execution": "0451b6f54b4fb838c088b31756df2a8bebb09e34e187d0766fe2d2036ec0dca8",
            "guard_execution": "8967f1956c1de253cc194927b8ee9e20e05501d1dc161ef88657e18a81b704ef",
            "guard_operation_types": "0ac183b41e93b456d2fd5a6dcbe63772d14baa42a3abbf9879b4df97bbd61b5b",
            "length_after_scrub": "d7621d39456aa354b3a41d4a30dbb9f29626ad72ccd0e33b1a35d9f2fa192417",
            "observed_framing": "fe864fa1855a8ff8bc2473d87bee06e7c22e2b80615093523433419374f7c141",
            "observed_guard_operations": "8e5b43bd629f7ceb405608173393c55ae9c05ea773a596d5928590a82f3bb8fa",
            "observed_guards": "a658d28e4cb77da715241b4c88bc3cf15bc7ae29dfbd952a2c9a8b75f9a1611a",
        },
    },
    "disjoint": {
        "unit_sha256": {"PacketClightDisjoint.v": "8fc2ea357f149a2285b2a0ee970db07e3a6e93a4cf8dbfab4637828461ff6633"},
        "binding_sha256": "6c992f6b3a6741f92de7d27e476c6b47870bfa398ad5bf3f397f4ac96367d25e",
        "statement_sha256": {
            "disjoint_execution": "624f646d3271fede9ec10b499864f8b7cbb05c82764eb652b8744d8715d4a083",
            "disjoint_operation_types": "3925fbb56e54454256d30f72d9851ed884defa746222cae3880a02da64d51347",
            "observed_disjoint": "cf151b094c04a8119a54f03bf63918386f96e4b27ed68437e366216719887c8f",
            "observed_disjoint_operations": "5cec6cfd182d1f335152d8b585a033841b7347c81fbed9be9c756552de5162d7",
        },
    },
    "fill": {
        "unit_sha256": {"PacketClightFill.v": "7983d19885b7aa0e5c263b9c56ecfbd07ce682f671f04058335ea1f248b32687"},
        "binding_sha256": "20eb63258705ed3b13ab1955529484150e7214211432b42e06bd87c23192b3f2",
        "statement_sha256": {
            "fill_execution": "0e7b9c7c5f3eaeaaa1a6bdfc19688a227edd9d0f8b9ca6fb380bd28742a071a7",
            "fill_operation_types": "533b28a89f904eb30a9415507514f330e75b6839c9e861f2bcc80e158f9d452c",
            "fill_store_types": "9bbef29cc54a2c619b6f5703568e1aa1fffc50d5836919cc076ce8c7d9bf19e8",
            "framing_to_decision": "cc71ff0acdbd0c65ead1f8d1c380845a7794920e131ce948465348eec4ed57d7",
            "observed_fill": "66ba58a780c8f70b0796e582a37d8c1f632081fe16c3138d3516076655d251d4",
            "observed_fill_operations": "9945a6f24e5c08240c5e1b06b7aabcbe761b6fc5841fd86627f49cec439ca627",
            "observed_scrub": "861591a4b0da9335186346ca471e12725893803e3a6fdae456edee2a521422b6",
            "scrub_execution": "ee0b5e5530d5dd70d2354cbb03eb7f78d330aad460a3b13554ff2bde0c745b33",
        },
    },
}

_SUCCESS_PROOFS: Final[dict[str, Record]] = {
    **_PROOFS,
    "guards": {
        **_PROOFS["guards"],
        "unit_sha256": {"PacketClightGuards.v": "2083751500565e54b8fbcd260edc63b506712baf3b0e52f51030df923701c149"},
    },
    "fill": {
        **_PROOFS["fill"],
        "unit_sha256": {"PacketClightFill.v": "d6077883af1f88853f9a51b1ea895d1560522969e0a78d77da47eeb5d77751d6"},
        "statement_sha256": {
            **_PROOFS["fill"]["statement_sha256"],
            "framing_to_decision": "2bdb44f78ab64b3eff8525d28972a9106b86cf46330e901c2aea51922ff5c911",
        },
    },
}


def verify_framing(report: Record, handoff: Record, dump: bytes) -> None:
    """Check each branch, typed operation, control and proof boundary against one Q39 dump."""
    _match(digest_bytes(dump), _DUMP, "framing dump")
    registers = _registers(dump.decode("ascii"))
    proofs = (_SUCCESS_PROOFS if holdfast_handoff_census.requires_packet_success(handoff["git_revision"])
              else _PROOFS)

    def check(name: str, function: int, build: Callable[[_Fragment], list[str]], refusals: list[str],
              assumptions: Record, flags: Record) -> None:
        fragment = _Fragment(registers, function)
        nodes = build(fragment)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"][name], {
            "nodes": nodes, "nodes_sha256": digest, "refused_observations": refusals,
        }, f"{name} observations")
        source = f"PacketClight{name.title()}.v"
        _match(report[name], {
            **proofs[name], **flags, "external_call_laws_proved": False,
            "proof_source_sha256": handoff["source_closure"][f"tools/toolchain/{source}"],
            "nodes_sha256": digest, "additional_operations": fragment.operations,
            "theorem_assumptions": holdfast_clight_instance.assumptions(handoff, assumptions),
        }, f"{name} execution")

    check("guards", _VALIDATOR, _guards, [
        "destination_minimum", "packet_minimum", "disjoint_target", "disjoint_result", "framing_exit",
        "magic", "flags", "boolean_cast", "header_exit", "limit", "short_circuit", "length_offset",
        "descriptor", "comparison", "length_exit",
    ], {
        "observed_framing": [], "observed_guards": [], "observed_guard_operations": [],
        "guard_operation_types": _ASSUMPTIONS, "length_after_scrub": _ASSUMPTIONS,
        "framing_execution": _CALL_ASSUMPTIONS, "guard_execution": _CALL_ASSUMPTIONS,
    }, {
        "changed_magic_refused": True, "changed_disjoint_call_refused": True, "guard_execution_proved": True,
        "framing_branch_proved": True, "disjoint_helper_proved": False, "scrub_execution_proved": False,
        "exit_blocks_proved": False,
    })
    check("disjoint", _DISJOINT, _disjoint, [
        "empty", "length", "base", "order", "touching", "forward_gap", "reverse_gap",
    ], {
        "observed_disjoint": [], "observed_disjoint_operations": [],
        "disjoint_operation_types": _ASSUMPTIONS, "disjoint_execution": _CALL_ASSUMPTIONS,
    }, {
        "touching_refused_mutant": True, "changed_gap_refused": True, "nonempty_spans_proved": True,
    })
    check("fill", _FILL, _fill, [
        "guard", "cursor", "stride", "store_address", "increment", "wrong_destination", "call_target",
        "starting_offset", "short_fill", "fill_value", "adjacency",
    ], {
        "observed_fill": [], "observed_scrub": [], "observed_fill_operations": [],
        "fill_operation_types": _ASSUMPTIONS, "fill_store_types": _POINTER,
        "fill_execution": _CALL_ASSUMPTIONS, "scrub_execution": _CALL_ASSUMPTIONS,
        "framing_to_decision": _CALL_ASSUMPTIONS,
    }, {
        "shortened_fill_refused": True, "doubled_stride_refused": True, "scrub_execution_proved": True,
        "framing_to_decision_proved": True, "disjoint_helper_proved": True, "exit_blocks_proved": False,
    })
