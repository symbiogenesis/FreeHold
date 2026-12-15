# SPDX-License-Identifier: Apache-2.0
"""Check the complete Q39 checksum loop against the [caller audit](holdfast_clight_caller.py#verify_caller)."""

from typing import Final

from vos.holdfast_clight import _ASSUMPTIONS, _CONTEXT, Record, _canonical, _match
from vos.holdfast_clight_caller import _checksum_operands, _move
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_SOURCES: Final = {
    "PacketLoop.ml": "07189951c441ece613a542c11aeae530ebc9833b946c93c707804e98ebb7b91f",
    "PacketClightLoop.v": "9dddc196df66715d24943eb27c7df974899f9b814622b6454b801d413cc016e8",
    "packet_clight_loop.py": "857810c7a16d2f7ff813d53aa1c88f4811f5d54f248ccd648f1bc956a0151366",
}
_PREMISES: Final = "d327f13da582ad0666f6454b7de83fb5cd3c13025a387606987d5990be94ef9c"
_OBSERVER: Final = "92a70f397bd4c288057e0965a3de13afdab0b9f2a4b52d5b6513287c5549709b"
_BINARY: Final = "ec94c6e088b80e9893148d3c55e3e8aa40b8006be64e0603c5da251b0c376a19"
_BINDING: Final = "b0557909a65e43d7a21dc8c23625ae15bc29d37fa16233e864a1b046f2944d06"
_UNIT: Final = "44831823389549e98d593752c077db708c21a351a4f5b0b5664bcb9c475c6956"
_STATEMENTS: Final = {
    "observed_loop": "551fabfece82a88a070ba02862c57da0041dfd5740a96dc015a074c9dd9cf5e0",
    "observed_moves": "8a0c2712627edcd046884978a30e78c5d42073cdc87d7514ff162b618373212e",
    "loop_operation_types": "6893da4dd9ec2183dd4979ced4b70623a01048b5815eb616142d41254c91845a",
    "checksum_loop": "3addf5ca26af5dd300be1f992c362928462c629fff72de2e5ab01f710040ec3c",
}
_MODULES: Final = {
    "rocq": "PacketClight",
    "memory": "PacketClightMemory",
    "execution": "PacketClightRead",
    "linkage": "PacketClightLink",
    "caller": "PacketClightCaller",
}


def _loop_nodes(operands: dict[int, str]) -> list[str]:
    """Reconstruct the binary Clight tree in preorder from the checksum registers."""
    index, accumulator = "i#45:u64", "acc#79:u8"

    def move(number: int, source: str) -> str:
        result, atom = operands[number].split("#", 1)
        return f"move {atom.split(':')[0]} {result.removesuffix('_result')} {source}"

    def update(left: str, right: str) -> str:
        return f"set 79 cast:u8(cast:u8(xor:u32(cast:u32({left}),cast:u32({right}))))"

    def seq(first: list[str], second: list[str]) -> list[str]:
        return ["seq", *first, *second]

    seed = seq([move(1, "rawLen#78:u8")], [update("90:u32", operands[1])])
    limit = seq([move(2, index)], [f"if lt:i32({operands[2]},4:u64)", "skip", "break"])
    guard = seq([move(3, index)], [move(4, "payloadLen#74:u64")])
    arguments = seq([move(5, "backing#43:*u8")], seq([move(6, "pkt#64:*struct#1")], [move(7, index)]))
    result = seq([move(8, "$121#121:u8")], [f"set 80 cast:u8({operands[8]})"])
    read = seq(seq(arguments, ["read 121"]), result)
    accumulate = seq(seq([move(9, accumulator)], [move(10, "holdfast_eval_0#80:u8")]),
                     [update(operands[9], operands[10])])
    branch = [f"if lt:i32({operands[3]},{operands[4]})", *seq(read, accumulate), "skip"]
    iteration = seq(limit, seq(guard, branch))
    increment = seq([move(11, index)], [f"set 45 add:u64({operands[11]},1:i32)"])
    loop = seq(["set 45 0:u64"], ["loop", *iteration, *increment])
    finish = seq([move(12, accumulator)], [f"return {operands[12]}"])
    return seq(seed, seq(loop, finish))


def verify_loop(report: Record, caller: Record, handoff: Record) -> None:
    """Join the conditional loop theorem and joint kernel audit to the verified caller."""
    try:
        closure = handoff["source_closure"]
        for name, expected in _SOURCES.items():
            _match(closure[f"tools/toolchain/{name}"], expected, f"loop source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "loop source closure")
        _match(report["producer_revision"], handoff["git_revision"], "loop revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "loop receipt")
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "loop premises")

        # The loop replay checks all six roots together. Each earlier unit
        # retains its statements, assumptions and controls from the caller.
        shared = {
            key: {k: v for k, v in caller[key].items() if k != "context_axioms"}
            for key in _MODULES
        }
        _match({key: value for key, value in report.items() if key not in ("internal_clight", "loop")}, {
            **{key: value for key, value in caller.items() if key != "internal_clight"},
            **shared, "scope": "holdfast-packet-clight-loop", "premises": report["premises"],
        }, "loop caller replay")

        internal = caller["internal_clight"]
        operands = _checksum_operands(caller["typed_temporaries"])
        nodes = _loop_nodes(operands)
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"], {
            **internal,
            "build": {**internal["build"], "observer_sha256": _OBSERVER, "instrumented_compiler_sha256": _BINARY},
            "loop": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": ["seed", "loop_bound", "exit", "selected_byte", "xor", "increment", "result"],
            },
        }, "loop observations")

        # The caller dispatch already covers checksum moves 5 through 8.
        kinds = {"u8": "I32", "u64": "I64"}
        moves = [_move(i, kinds[operands[i].split(":")[1]]) for i in (1, 2, 3, 4, 9, 10, 11, 12)]
        _match(report["loop"], {
            "proof_source_sha256": _SOURCES["PacketClightLoop.v"], "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightLoop.v": _UNIT}, "statement_sha256": _STATEMENTS,
            "theorem_assumptions": {
                "observed_loop": [], "observed_moves": [], "loop_operation_types": _ASSUMPTIONS,
                "checksum_loop": _CALL_ASSUMPTIONS,
            },
            "checked_modules": [*_MODULES.values(), "PacketClightLoop"], "context_axioms": _CONTEXT,
            "nodes_sha256": digest, "additional_moves": moves, "changed_seed_refused": True,
            "external_call_laws_proved": False, "whole_loop_proved": True,
        }, "loop execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight loop: {error}") from error
