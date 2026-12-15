# SPDX-License-Identifier: Apache-2.0
"""Bind the validator's checksum comparison to the [complete loop](holdfast_clight_loop.py#verify_loop)."""

from typing import Final

from vos import holdfast_handoff_census
from vos.holdfast_clight import (
    _ASSUMPTIONS,
    _CHECKSUM,
    _CONTEXT,
    _VALIDATOR,
    Record,
    _canonical,
    _match,
    _registers,
    _temporary,
)
from vos.holdfast_clight_caller import _POINTER, _move
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_PREMISES: Final = "23ee9f7ca9a26d5ac3476fa2b7ee0e98adaf08baa72af8273417e163324c38b6"
_OBSERVER: Final = "bcd01bfe7772d5752b9ff3fa6db82e4ab9605af827e6e4fd3a9f8342ffcca10b"
_BINARY: Final = "192bbf576d4380ff35a2c76b293242599b8693a76ca977c9e2ef9cea523fe7db"
_BINDING: Final = "e8630ea88a34571264e549e64e90c58441fc453094747be77736f78aaef898ba"
_UNIT: Final = "8ceafe043f486037b4d3f07e297c3eed2351b106f062f49b75b43452f84ca1d4"
_STATEMENTS: Final = {
    "checksum_decision": "0fa9de3950b24057c97e371071192a5e8d7b155b551c655360d9a1d25c7ffc88",
    "checksum_rejection": "bd85fa7759d5fdcb402572bb6ec6a27030101925192f6fcf10c477b0c4605f03",
    "checksum_symbol": "a78f7752681c79463ddedb1da6f43ff208277abd8ba3ef91d94977486a93a862",
    "decision_operation_types": "a417dc49bb1203ac2838d3bfdb9511ea4c5449a71e6643c81eb7fc968919a2ca",
    "guard_arguments": "cf743b0dd3b2e2072a85b46700fae03cf6b88d78cc575dc5087f9b2b93d2cb73",
    "observed_decision": "6cc5ba57ce278f49dacf7c88257298acd719657bbb2c298cc7cef484e2838a2b",
    "observed_validator_moves": "89ecf0987f01a19e70bb7c1101a1241842f686d99fcea167c4857febf71e4803",
}


def _decision_fragment(dump: bytes) -> tuple[list[str], list[Record]]:
    """Recover each move's result register, word width and primitive from the checked dump."""
    registers = _registers(dump.decode("ascii"))
    types = {
        "unsigned char": ("u8", "I32"), "unsigned long long": ("u64", "I64"),
        "unsigned char *": ("*u8", "Cap"), "struct holdfast_span_byte *": ("*struct#1", "Cap"),
    }
    values: dict[int, str] = {}
    moves: list[Record] = []
    for number in (44, *range(95, 102)):
        name = _temporary(_VALIDATOR, number)
        atom, declared = registers[name]
        ty, kind = types[declared]
        values[number] = f"{name[1:]}#{atom}:{ty}"
        moves.append(_move(number, kind, function=_VALIDATOR))

    def move(index: int, source: str) -> str:
        result, token = values[index], _temporary(_VALIDATOR, index)[1:].removesuffix("_result")
        return f"move {result} {token} {source}"

    raw, length = "rawLen#78:u8", "payloadLen#74:u64"
    actual, expected = "actualChecksum#85:u8", "expectedChecksum#83:u8"
    result = "$128#128:u8"
    arguments = " ".join(values[i] for i in range(95, 99))
    return [
        f"PrepareAndValidatePacket#{_VALIDATOR} compartment#48 default locals 0",
        "seq", move(44, raw), f"set {length} cast:u64({values[44]})",
        "guards 6 preserve operands",
        "seq", "seq", "seq", move(95, "backing#43:*u8"), "seq", move(96, "pkt#64:*struct#1"),
        "seq", move(97, raw), move(98, length),
        f"call {result} ComputePacketChecksum#{_CHECKSUM} u8(*u8,*struct#1,u8,u64) {arguments}",
        "seq", move(99, result), f"set {actual} cast:u8({values[99]})",
        "seq", move(100, actual), move(101, expected),
        f"if ne:i32({values[100]},{values[101]}) reject skip",
    ], moves


def verify_decision(report: Record, loop: Record, handoff: Record, dump: bytes) -> None:
    """Check conditional branch selection, preserving the guard and exit obligations."""
    try:
        closure = handoff["source_closure"]
        for name in ("PacketDecision.ml", "PacketClightDecision.v", "packet_clight_decision.py"):
            path = f"tools/toolchain/{name}"
            _match(closure[path], holdfast_handoff_census.DECISION_SOURCES[path], f"decision source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "decision source closure")
        _match(report["producer_revision"], handoff["git_revision"], "decision revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "decision receipt")
        _match(report["clight_sha256"], digest_bytes(dump), "decision dump")
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "decision premises")

        # The joint context moves to the new root. Earlier proof statements,
        # assumptions and controls must agree with the separate loop replay.
        shared = {k: v for k, v in loop["loop"].items() if k not in ("checked_modules", "context_axioms")}
        _match({k: v for k, v in report.items() if k not in ("internal_clight", "decision")}, {
            **{k: v for k, v in loop.items() if k != "internal_clight"},
            "loop": shared, "scope": "holdfast-packet-clight-decision", "premises": report["premises"],
        }, "decision loop replay")

        internal = loop["internal_clight"]
        nodes, moves = _decision_fragment(dump)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"], {
            **internal,
            "build": {**internal["build"], "observer_sha256": _OBSERVER, "instrumented_compiler_sha256": _BINARY},
            "decision": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": [
                    "signed_length", "guard_frame", "wrong_pointer", "wrong_length", "call_target",
                    "result", "both_actual", "comparison", "branch",
                ],
            },
        }, "decision observations")
        _match(report["decision"], {
            "proof_source_sha256": closure["tools/toolchain/PacketClightDecision.v"], "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightDecision.v": _UNIT}, "statement_sha256": _STATEMENTS,
            "theorem_assumptions": {
                "observed_decision": [], "observed_validator_moves": [], "checksum_symbol": _POINTER,
                "decision_operation_types": _ASSUMPTIONS, "guard_arguments": _CALL_ASSUMPTIONS,
                "checksum_decision": _CALL_ASSUMPTIONS, "checksum_rejection": _CALL_ASSUMPTIONS,
            },
            "checked_modules": [*loop["loop"]["checked_modules"], "PacketClightDecision"],
            "context_axioms": _CONTEXT, "nodes_sha256": digest, "additional_moves": moves,
            "reversed_comparison_refused": True, "source_decision_proved": True,
            "shortened_scrub_refused": True, "rejection_entry_memory_proved": True,
            "guard_execution_proved": False, "exit_blocks_proved": False, "external_call_laws_proved": False,
        }, "decision execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight decision: {error}") from error
