# SPDX-License-Identifier: Apache-2.0
"""Check the Q39 packet reader against the [representation replay](holdfast_clight.py#verify_representation)."""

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
from vos.receipts import digest_bytes

_SOURCES: Final = {
    "PacketReader.ml": "8ed021d10d05512e72594a788e8b98c2064f885d8cba4c10d93a090170ead6a5",
    "PacketClightRead.v": "2c1bfda0fbd8c010c6468d05499ea4ca06e3f43a05ba4e7c413547e79b0633b3",
    "packet_clight_binding.py": "67b1afa0ccd6e5cc1ab4645c1e3cba46e37ee53d101f550deda20ea2074f122d",
    "packet_clight_reader.py": "468808ec1639014d1b1c3c548b02415937f908c230d896982a62fa190d54a4c9",
}
_PREMISES: Final = "4da21cf492fef227b8ddb89a9856ceb4bee4822c2b336614fa1ed506d3ac22cf"
_BINARY: Final = "5c47b024422ac96e60aea8e487873bf7970c72cf962dae11ae0046a7c8b8d106"
_BINDING: Final = "09d02010fc7f7d37b47bba1851fafee1eff1bc6558d9d8b40b996fb8145abf08"
_UNIT: Final = "2590cba7eb2e825e161f3ade3e7073a2b22d558cebe54ae339588cd95e72da24"
_STATEMENTS: Final = {
    "checksum_call": "b9b394511578e38884f00f350ed4afaabe761cb07cb1b4d2392274ac99973355",
    "checksum_operations": "397082cc64f190094bd80c0a1df41910c0207297105794aaf5142e70da5e933e",
    "checksum_site": "0d3fa395f7497fd52879eb71bdc108e7be227c3a1c1987d3a1dc27793d15960d",
    "observed_read": "8432026a670dcdb1d1b9ccb454417c001aab3fe02e5cbdb181a4cd6893f328f5",
    "reader_controls": "c5e7df68ea95f006d682d9d6a6c966f861620001ddc1b31542746dd3d93f3e9e",
}
_CALL_ASSUMPTIONS: Final = sorted([
    *_ASSUMPTIONS,
    "compcert.common.Events.external_functions_sem",
    "compcert.common.Events.inline_assembly_sem",
])


def _observer_operand(temporaries: Record, function: int, operation: int) -> str:
    types = {
        "unsigned char": "u8", "unsigned char *": "*u8",
        "unsigned long long": "u64", "unsigned long long *": "*u64",
        "struct holdfast_span_byte *": "*struct#1",
    }
    name = _temporary(function, operation)
    row = temporaries[name]
    return f"{name[1:]}#{row['value_id']}:{types[row['type']]}"


def _reader_nodes(temporaries: Record) -> list[str]:
    """Recover the helper, its checksum caller and the move that consumes its result."""
    operations = _OPERATIONS[_READ]
    ids = {i: temporaries[_temporary(_READ, i)]["value_id"] for i in operations}
    values = {i: _observer_operand(temporaries, _READ, i) for i in operations}
    backing, span, index = "backing#43:*u8", "s#48:*struct#1", "idx#49:u64"
    steps = (
        ("*u8(*u8)", backing),
        ("*struct#1(*struct#1)", span),
        ("*u64(*struct#1,i64)", f"{values[2]} 0:i64"),
        ("u64(*u64)", values[3]),
        ("u64(u64)", index),
        ("*u8(*u8,i64)", f"{values[1]} mul:i64(cast:i64(add:u64({values[4]},{values[5]})),1:i64)"),
        ("u8(*u8)", values[6]),
    )
    # The Clight small-step proof fixes the binary sequence tree. In order,
    # the cursor calculation, index move and byte address form one subtree.
    address = f"(((({ids[2]},{ids[3]}),{ids[4]}),{ids[5]}),{ids[6]})"
    arena, packet, step = (_observer_operand(temporaries, _CHECKSUM, i) for i in (5, 6, 7))
    reader = f"holdfast_span_read#{_READ}"
    return [
        f"{reader} compartment#48 u8 default",
        f"parameters {backing} {span} {index}",
        "temporaries " + " ".join(values[i] for i in reversed(operations)),
        *(f"builtin {ids[i]} __vos_typed_{_READ}_{i} {signature} {args}"
          for i, (signature, args) in zip(operations, steps, strict=True)),
        f"return {values[7]}",
        f"body ((({ids[1]},{address}),{ids[7]}),return)",
        f"ComputePacketChecksum#{_CHECKSUM} compartment#48 call #121:u8 {reader} "
        f"u8(*u8,*struct#1,u64) {arena} {packet} add:u64(4:u64,{step})",
        f"next builtin 364 __vos_typed_{_CHECKSUM}_8 u8(u8) #121:u8",
    ]


def verify_read(report: Record, representation: Record, handoff: Record) -> None:
    """Verify the conditional call audit against the authenticated Q25ba representation."""
    try:
        closure = handoff["source_closure"]
        sources = _SOURCES
        revision = handoff["git_revision"]
        if holdfast_handoff_census.requires_rejections(revision):
            proof_sources = (holdfast_handoff_census.PACKET_SUCCESS_SOURCES
                             if holdfast_handoff_census.requires_packet_success(revision)
                             else holdfast_handoff_census.REJECTION_SOURCES)
            sources = {**sources, "packet_clight_binding.py": proof_sources["tools/toolchain/packet_clight_binding.py"]}
        for name, expected in sources.items():
            _match(closure[f"tools/toolchain/{name}"], expected, f"reader source {name}")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "reader source closure")
        _match(report["producer_revision"], handoff["git_revision"], "reader revision")
        _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], "reader receipt")
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "reader premises")
        _match({k: v for k, v in report.items() if k not in ("internal_clight", "execution")}, {
            **{k: v for k, v in representation.items() if k != "internal_clight"},
            "scope": "holdfast-packet-clight-read", "premises": report["premises"],
        }, "reader representation")

        # The extension appends the reader to the same OCaml observer. Only
        # its source and instrumented binary change in the private rebuild.
        internal = representation["internal_clight"]
        build = {
            **internal["build"],
            "observer_sha256": "b9c0f8e993d1b9aa6709d7253e89707bcefe6f1537190f7858fd09704f19bd42",
            "instrumented_compiler_sha256": _BINARY,
        }
        nodes = _reader_nodes(representation["typed_temporaries"])
        digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
        _match(report["internal_clight"], {
            **internal, "build": build,
            "reader": {
                "nodes": nodes, "nodes_sha256": digest,
                "refused_observations": [
                    "sequence_tree", "cursor_field", "index_move", "read_signature",
                    "return_temporary", "call_result", "caller_compartment", "result_move",
                ],
            },
        }, "reader observations")
        _match(report["execution"], {
            "proof_source_sha256": _SOURCES["PacketClightRead.v"],
            "binding_sha256": _BINDING,
            "unit_sha256": {"PacketClightRead.v": _UNIT},
            "nodes_sha256": digest, "statement_sha256": _STATEMENTS,
            "theorem_assumptions": {
                "observed_read": [], "checksum_operations": _ASSUMPTIONS, "reader_controls": _ASSUMPTIONS,
                "checksum_call": _CALL_ASSUMPTIONS, "checksum_site": _CALL_ASSUMPTIONS,
            },
            "context_axioms": _CONTEXT, "changed_call_result_refused": True, "external_call_laws_proved": False,
        }, "reader execution")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight reader: {error}") from error
