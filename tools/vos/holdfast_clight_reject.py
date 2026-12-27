# SPDX-License-Identifier: Apache-2.0
"""Check the validator's four error returns and the invalidation of the result view."""

from typing import Final

from vos import holdfast_clight_instance
from vos.holdfast_clight import _ASSUMPTIONS, _VALIDATOR, Record, _match, _registers, _temporary
from vos.holdfast_clight_caller import _POINTER
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_INVALIDATE: Final = 57
_SPAN: Final = "*struct#1"
_PACKET: Final = "*struct#8"
_RESULT: Final = "*struct#11"
_DECLARED: Final = {
    _SPAN: "struct holdfast_span_byte *", _PACKET: "struct holdfast_ValidatedPacket *",
    _RESULT: "struct holdfast_Result_ValidatedPacket_ValidationError *",
    "*i32": "int *", "u64": "unsigned long long", "*u64": "unsigned long long *",
}
_PRIMITIVES: Final = {
    "CopyPtr": {"name": "move", "payload_kind": "Cap"},
    "FieldAddr": {"name": "address"},
    "Shift": {"name": "advance"},
    "ReadLong": {"name": "load", "payload_kind": "I64", "width": 8, "extension": "none"},
    "WriteInt": {"name": "store", "payload_kind": "I32", "width": 4},
    "WriteLong": {"name": "store", "payload_kind": "I64", "width": 8},
}
_BINDING: Final = "25e0cd0ba3eb533cd3838235f38c22c879fa9706f231e135f73b7fffdda1acd2"
_UNIT: Final = "237f91ac3acd9421f5329c2e7b15a6e2d36bccc41d4ac3c46a77d1848eb00102"
_STATEMENTS: Final = {
    "framing_to_rejection": "3e0682096a7c055830c67b16fe2c48e21b6bb79b2704c8f5fc4b9fb31ae6b52c",
    "fresh_result": "acce932543c0eb70e5f78efa122bfae9949cefa90ee7268b67d3fed05ccc84ab",
    "invalidation_execution": "b95e74469db01a26b591206d2c4b303c83bf494d0784b6bd584c6fea294bf676",
    "observed_invalidate": "1444ee809df67f1c4100bfd787203e0f2169700322a47352d77a9c268cd96301",
    "observed_rejection_operations": "96c959e0536c0fcee2993ca847fb78bdc30b4877f5d682bd3a97913c37115c09",
    "observed_rejections": "852d01ef27631ec071a13f04f530be3d1a65362024b806963bb65be64705a734",
    "observed_validator_params": "28aef57a040f86eab9b879f290e1ab25ee8484ec946e206160653467534c185e",
    "reject_operation_types": "d73215156958ab70944a476fb6fa945d301c4e07ebbfd2c849d3d775c98ba626",
    "rejection_execution": "29203c3b3096a30e2043609753cc4c4f3aaa49834483ff491496e6cf0a473191",
    "rejection_result": "e10c257b48a0b16035ff21f1661711ded259688f11d15cdc9079e8d5ead01d34",
    "validator_entry": "30fe82f50d1f1c84a86e97270b8e08e046ee6f0cd0ce17309380e0d3642dbb12",
}


def _seq(first: list[str], second: list[str], *rest: list[str]) -> list[str]:
    """Retain the right-associated Clight statement tree in preorder."""
    tail = _seq(second, *rest) if rest else second
    return ["seq", *first, *tail]


def _printed(value: str) -> str:
    name, _, kind = value.partition(":")
    if "#" in name:
        return "$" + name.partition("#")[0]
    return name + {"i32": "", "i64": "LL", "u64": "LLU"}[kind]


class _Block:
    """Pair observer nodes with printed statements, taking result atoms from Q39 declarations."""

    def __init__(self, registers: dict[str, tuple[int, str]], function: int) -> None:
        self.registers = registers
        self.function = function
        self.values: dict[int, str] = {}
        self.operations: list[Record] = []
        self.declarations: list[str] = []
        self.lines: list[str] = []

    def emit(self, index: int, primitive: str, result: str, *args: int | str) -> list[str]:
        operands = [self.values[arg] if isinstance(arg, int) else arg for arg in args]
        name = _temporary(self.function, index)
        token = name[1:].removesuffix("_result")
        self.operations.append({"token": token, "primitive": primitive, "operation": _PRIMITIVES[primitive]})
        assignment, target = "", "-"
        if result != "void":
            atom, declared = self.registers[name]
            _match(declared, _DECLARED[result], f"rejection type {name}")
            self.declarations.append(f"register {declared}{'' if declared.endswith('*') else ' '}{name};")
            self.values[index] = f"{name[1:]}#{atom}:{result}"
            assignment, target = f"{name} = ", str(atom)
        self.lines.append(f'{assignment}builtin builtin "{token}"({", ".join(map(_printed, operands))});')
        signature = ",".join(value.partition(":")[2] for value in operands)
        return [f'builtin {target} {token} {result}({signature}) {" ".join(operands)}']

    def field(self, index: int, base: str, offset: int, result: str) -> list[str]:
        return _seq(self.emit(index, "CopyPtr", base.partition(":")[2], base),
                    self.emit(index + 1, "Shift", result, index, f"{offset}:i64"))


def _invalidation(block: _Block) -> list[str]:
    out, source = f"out#44:{_SPAN}", f"s#48:{_SPAN}"
    writes = []
    # The invalid view keeps cursor, base and length but loses its tag and both rights.
    for i, offset in ((1, 0), (7, 8), (13, 16)):
        target = block.field(i, out, offset, "*u64")
        read = _seq(block.field(i + 2, source, offset, "*u64"), block.emit(i + 4, "ReadLong", "u64", i + 3))
        writes.append(_seq(target, read, block.emit(i + 5, "WriteLong", "void", i + 1, i + 4)))
    for i, offset in ((19, 24), (22, 28), (25, 32)):
        writes.append(_seq(block.field(i, out, offset, "*i32"), block.emit(i + 2, "WriteInt", "void", i + 1, "0:i32")))
    return [
        f"holdfast_span_invalidate#{_INVALIDATE} compartment#48 void default",
        f"parameters {out} {source}", "temporaries " + " ".join(reversed(block.values.values())),
        *_seq(*writes),
    ]


def _arm(block: _Block, start: int, error: int) -> list[str]:
    """Write the failure flag, reason and zero count, then invalidate the view and return."""
    out = f"out#44:{_RESULT}"
    status = _seq(block.field(start, out, 0, "*i32"), block.emit(start + 2, "WriteInt", "void", start + 1, "0:i32"))
    code = _seq(block.field(start + 3, out, 4, "*i32"),
                block.emit(start + 5, "WriteInt", "void", start + 4, f"{error}:i32"))
    count = _seq(block.field(start + 6, out, 8, _PACKET), block.emit(start + 8, "Shift", "*u64", start + 7, "0:i64"))
    clear = _seq(count, block.emit(start + 9, "WriteLong", "void", start + 8, "0:u64"))
    view = _seq(block.field(start + 10, out, 8, _PACKET), block.emit(start + 12, "Shift", _SPAN, start + 11, "8:i64"))
    address = _seq(view, block.emit(start + 13, "FieldAddr", _SPAN, start + 12))
    setup = _seq(address, block.emit(start + 14, "CopyPtr", _SPAN, f"dst#61:{_SPAN}"))
    arg, dst = block.values[start + 13], block.values[start + 14]
    block.lines.extend((f"holdfast_span_invalidate ({_printed(arg)}, {_printed(dst)});", "return;"))
    call = f"call holdfast_span_invalidate#{_INVALIDATE} void({_SPAN},{_SPAN}) {arg} {dst}"
    return _seq(status, code, clear, _seq(setup, [call]), ["return"])


def _fragment(dump: bytes) -> tuple[list[str], list[Record]]:
    def normalized(fragment: str) -> str:
        return " ".join(fragment.split()).replace('" (', '"(')

    text = dump.decode("ascii")
    registers = _registers(text)
    span = _DECLARED[_SPAN]
    helper = _Block(registers, _INVALIDATE)
    nodes = _invalidation(helper)
    body = [
        f"void holdfast_span_invalidate({span}out, {span}s) {{",
        *reversed(helper.declarations), *helper.lines, "}",
    ]
    _match(normalized(text).count(" ".join(body)), 1, "rejection invalidation helper")
    signature = f"void PrepareAndValidatePacket(unsigned char *backing, {_DECLARED[_RESULT]}out, {span}dst, {span}pkt)\n{{"
    _match(text.count(signature), 1, "rejection parameter order")
    validator = normalized(text.partition(signature)[2].partition("\n}")[0])
    _match(validator.count("holdfast_span_invalidate"), 4, "rejection call count")
    nodes.append(f"validator backing#43:*u8 out#44:{_RESULT} dst#61:{_SPAN} pkt#64:{_SPAN}")
    operations = helper.operations.copy()
    for error, start in enumerate((15, 48, 80, 102), start=1):
        block = _Block(registers, _VALIDATOR)
        guards = [_temporary(_VALIDATOR, start - 1)]
        if error == 4:
            guards.insert(0, _temporary(_VALIDATOR, start - 2))
        for name in guards:
            _match(registers[name][1], "unsigned char" if error == 4 else "int", "rejection guard type")
        nodes.append("reject " + "!=".join(str(registers[name][0]) for name in guards))
        nodes.extend(_arm(block, start, error))
        operations.extend(block.operations)
        branch = " ".join([f"if ({' != '.join(guards)}) {{", *block.lines, "}"])
        _, matched, validator = validator.partition(branch)
        _match(bool(matched), True, f"rejection arm {error}")
    return nodes, operations


def verify_rejections(report: Record, handoff: Record, dump: bytes) -> None:
    """Check the rejection unit under the [joint header audit](holdfast_clight_header.py#verify_header)."""
    try:
        nodes, operations = _fragment(dump)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"]["rejections"], {
            "nodes": nodes, "nodes_sha256": digest,
            "refused_observations": [
                "parameter_order", "input_descriptor", "retained_tag", "readable", "writable", "framing_status",
                "header_code", "length_code", "checksum_code", "copied_count", "view_offset", "call_target", "fallthrough",
            ],
        }, "rejection observations")
        _match(report["rejections"], {
            "proof_source_sha256": handoff["source_closure"]["tools/toolchain/PacketClightReject.v"],
            "binding_sha256": _BINDING, "unit_sha256": {"PacketClightReject.v": _UNIT},
            "statement_sha256": _STATEMENTS, "theorem_assumptions": holdfast_clight_instance.assumptions(handoff, {
                "observed_invalidate": [], "observed_validator_params": [], "observed_rejections": [],
                "observed_rejection_operations": [], "reject_operation_types": _ASSUMPTIONS,
                "fresh_result": _ASSUMPTIONS, "rejection_result": _ASSUMPTIONS,
                "invalidation_execution": _CALL_ASSUMPTIONS, "rejection_execution": _CALL_ASSUMPTIONS,
                "validator_entry": _POINTER, "framing_to_rejection": _CALL_ASSUMPTIONS,
            }),
            "nodes_sha256": digest, "additional_operations": operations,
            "changed_checksum_error_refused": True, "shifted_permission_refused": True,
            "framing_to_rejection_proved": True, "success_exit_proved": False, "external_call_laws_proved": False,
        }, "rejection execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight rejection: {error}") from error
