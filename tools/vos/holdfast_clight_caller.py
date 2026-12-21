# SPDX-License-Identifier: Apache-2.0
"""Bind the checksum branch and descriptor proofs to the [reader call](holdfast_clight_read.py#verify_read)."""

from typing import Final

from vos import holdfast_handoff_census
from vos.holdfast_clight import (
    _ASSUMPTIONS,
    _CHECKSUM,
    _CONTEXT,
    _OPERATIONS,
    _READ,
    Record,
    _canonical,
    _match,
    _temporary,
)
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS, _observer_operand
from vos.receipts import digest_bytes

_SOURCES: Final = {
    "PacketCaller.ml": "5690d38cb1cbfc5d7ef13e4a2fab9b5788951401841f084d27bf75178e18b791",
    "PacketClightCaller.v": "4ef801706a9b85d03646ab476102c2dbc5b7c6e802640354eae1b26611813931",
    "PacketClightLink.v": "58ef133e178122a87351293ee233d80fcd3fd66bb1e0b3abb57cc659702df41a",
    "packet_clight_caller.py": "c62e548a125b3128ff9cbe5ac4a9b8f6ddd73a220b7af2d99c715f5d6b1d4e8d",
}
_PREMISES: Final = "fd50ed8d3b25f162e7b61a489afcf086f9df6e23544a908d61eff5454385708d"
_OBSERVER: Final = "fe58e1a38446f430ef8cc2342f4db20dd0000b4548bf43c825d23b7e5a8821a4"
_BINARY: Final = "0c3dca949171b19223c58194619c016473879ccccdcaeb875127bf5f076feffb"
_BINDING: Final = "1818210e2c17995c06db80ac778f5b5f2e508ff406f11a92d43bf2dffcd483a0"
_UNIT: Final = "0509714a01d7d822dd07da19ecfcff8af9a335c43a864ba76a1eddcc121aa039"
_POINTER: Final = ["compcert.riscV.Archi.ptr64"]
_LINK_STATEMENTS: Final = {
    "descriptor_cursor": "15f568b3fc0015491c878bcd208dbb4e31c5f698e1ed751e995131c10601e432",
    "descriptor_frame": "32791433ddad917317c1eba4acd9ba0422337e0ed191310b2b8556a9a01a1898",
    "descriptor_fresh": "99165559eb0b53f018053f2cc7cc3322d4fcffd7371e774bb851919e02e1d4ac",
    "descriptor_reads": "89737c7cd60ba5ad048db1934f0042e3ffc7f693438fa488f6837115ff56001b",
    "reader_symbol": "2aa5274cad1595f460365837af689b179d4a1802c68f32df3a7a3b0225909788",
    "reader_unshadowed": "d583e2976a9bb87f7bd098d9045bc77bf68bbe145a283ac236be9eab0353c9ef",
}
_CALLER_STATEMENTS: Final = {
    "checksum_caller": "a46dc31d9fe7d71caf1dc58c99f63bf3c2ff7eb8c736291c9cc3fcdd2aa80777",
    "checksum_entry": "34c295d00f8aff69fa4b4c264eca74deb1b597eb375d621bc004d52f54ee4efb",
    "observed_caller": "c1f93c510865ca899eafe9cab3891b20537e3b23db30b076150da8ca67c5daa5",
    "observed_operations": "aca2221b19d47148bf0ca5a73b72404981be415ce200178e6e31b2e745460692",
    "operation_types": "3edeca29e844f2b6e46b075b9a648cd702b0d38c84f899a2a275d51be5c299cf",
    "reader_operations": "cb4da9d6d917e76b0dd9639583158d095d97c3ab42bcd472480e493a0407b15b",
}


def _checksum_operands(temporaries: Record) -> dict[int, str]:
    """Recover all checksum results in Q39 allocation order from the checked packet operands."""
    # In the reviewed dump the five results outside the expression audit
    # are bytes. All twelve results occupy consecutive identifiers.
    base = temporaries[_temporary(_CHECKSUM, 2)]["value_id"] - 2
    return {
        i: _observer_operand(temporaries, _CHECKSUM, i) if i in _OPERATIONS[_CHECKSUM]
        else f"{_temporary(_CHECKSUM, i)[1:]}#{base + i}:u8"
        for i in range(1, 13)
    }


def _caller_nodes(temporaries: Record) -> list[str]:
    operands = _checksum_operands(temporaries)
    ids = {i: temporaries[_temporary(_CHECKSUM, i)]["value_id"] for i in (5, 6, 7)}
    ids[8] = ids[7] + 1
    caller = f"ComputePacketChecksum#{_CHECKSUM}"
    reader = f"holdfast_span_read#{_READ}"
    backing, span, index, result = "backing#43:*u8", "pkt#64:*struct#1", "i#45:u64", "$121#121:u8"

    def move(number: int, source: str) -> str:
        ty = operands[number].split(":")[1]
        return f"builtin {ids[number]} __vos_typed_{_CHECKSUM}_{number} {ty}({ty}) {source}"

    arguments = f"({ids[5]},({ids[6]},{ids[7]}))"
    return [
        f"{caller} compartment#48 u8 default locals 0",
        f"definitions {reader} 1 {caller} 1",
        f"parameters {backing} {span} rawLen#78:u8 payloadLen#74:u64",
        "temporaries " + " ".join(reversed(operands.values())) + f" acc#79:u8 {index} holdfast_eval_0#80:u8 {result}",
        f"guard lt:i32({operands[3]},{operands[4]})",
        move(5, backing), move(6, span), move(7, index),
        f"call 121 {reader}",
        move(8, result),
        f"set 80 cast:u8({operands[8]})",
        f"body (({arguments},call),({ids[8]},80))",
    ]


def _move(number: int, kind: str, *, function: int = _CHECKSUM) -> Record:
    return {
        "token": f"__vos_typed_{function}_{number}",
        "operation": {"name": "move", "payload_kind": kind},
        "primitive": {"Cap": "MoveCap", "I64": "Move64", "I32": "Move32"}[kind],
    }


def _operations(temporaries: Record) -> list[Record]:
    """Assign each audited Q39 token its primitive in the Rocq dispatch table."""
    primitives = ("MoveCap", "MoveCap", "Advance", "Load64", "Move64", "Advance", "Load8")
    reader = [
        {"token": f"__vos_typed_{_READ}_{i}", "primitive": op,
         "operation": temporaries[_temporary(_READ, i)]["operation"]}
        for i, op in zip(_OPERATIONS[_READ], primitives, strict=True)
    ]
    # The result of the call is an unsigned byte carried by an I32 register.
    return [*reader, *(_move(i, temporaries[_temporary(_CHECKSUM, i)]["kind"]) for i in (5, 6, 7)), _move(8, "I32")]


def verify_caller(report: Record, read: Record, handoff: Record) -> None:
    """Check both branches of the conditional replay against the authenticated reader."""
    try:
        closure = handoff["source_closure"]
        sources = _SOURCES
        statements = _LINK_STATEMENTS
        if holdfast_handoff_census.requires_rejections(handoff["git_revision"]):
            # The fresh descriptor stores the caller's write bit, independent
            # of the read-only borrow used to access packet bytes.
            link = holdfast_handoff_census.REJECTION_SOURCES["tools/toolchain/PacketClightLink.v"]
            sources = {**sources, "PacketClightLink.v": link}
            statements = {
                **statements,
                "descriptor_reads": "6bb989c6b86c7c828e2cfd71928a9968ffc31c467584dc8b5c9c2a0ec2f2e69f",
                "descriptor_fresh": "68c76f5749264042b59ccdc63113a029cb8e3ffac4bde62a40374e421b5438a8",
            }
        for name, expected in sources.items():
            _match(closure[f"tools/toolchain/{name}"], expected, f"caller source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "caller source closure")
        _match(report["producer_revision"], handoff["git_revision"], "caller revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "caller receipt")
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "caller premises")
        _match({k: v for k, v in report.items() if k not in ("internal_clight", "linkage", "caller")}, {
            **{k: v for k, v in read.items() if k != "internal_clight"},
            "scope": "holdfast-packet-clight-caller", "premises": report["premises"],
        }, "caller read replay")

        internal = read["internal_clight"]
        nodes = _caller_nodes(read["typed_temporaries"])
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"], {
            **internal,
            "build": {**internal["build"], "observer_sha256": _OBSERVER, "instrumented_compiler_sha256": _BINARY},
            "caller": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": [
                    "duplicate_reader", "caller_locals", "argument_source", "argument_type", "move_token",
                    "call_result", "cast_destination", "cast_source", "sequence_tree",
                ],
            },
        }, "caller observations")
        _match(report["linkage"], {
            "unit_sha256": {"PacketClightLink.v": sources["PacketClightLink.v"]},
            "statement_sha256": statements, "context_axioms": _CONTEXT,
            "theorem_assumptions": {
                "reader_symbol": _POINTER, "reader_unshadowed": _POINTER,
                "descriptor_reads": _ASSUMPTIONS, "descriptor_fresh": _ASSUMPTIONS,
                "descriptor_cursor": _ASSUMPTIONS, "descriptor_frame": _ASSUMPTIONS,
            },
            "length_as_cursor_refused": True,
        }, "caller linkage")
        _match(report["caller"], {
            "proof_source_sha256": _SOURCES["PacketClightCaller.v"], "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightCaller.v": _UNIT}, "nodes_sha256": digest,
            "operations": _operations(read["typed_temporaries"]), "statement_sha256": _CALLER_STATEMENTS,
            "theorem_assumptions": {
                "observed_caller": [], "observed_operations": [], "checksum_entry": _POINTER,
                "operation_types": _ASSUMPTIONS, "reader_operations": _CALL_ASSUMPTIONS,
                "checksum_caller": _CALL_ASSUMPTIONS,
            },
            "context_axioms": _CONTEXT, "length_as_index_refused": True,
            "external_call_laws_proved": False, "whole_loop_proved": False,
        }, "caller execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight caller: {error}") from error
