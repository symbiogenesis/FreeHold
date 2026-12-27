# SPDX-License-Identifier: Apache-2.0
"""Recover the external laws required by the [Clight rejection path](holdfast_clight_reject.py#verify_rejections)."""

import re
from typing import Final

from vos import holdfast_clight_instance, holdfast_handoff_census
from vos.holdfast_clight import _ASSUMPTIONS, Record, _canonical, _match, _registers
from vos.holdfast_clight_framing import _TYPES
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.holdfast_clight_reject import _DECLARED
from vos.receipts import digest_bytes

_RESULT_TYPES: Final = {**_TYPES, **{decl: ty for ty, decl in _DECLARED.items()}}
_EMPTY_SPAN_TEST: Final = "__vos_typed_60_7"
_BINDING: Final = "7132511d7916281d01e9d08e85a63e628d6e7e988afb93bf6078d63e3c7c4a62"
_UNIT: Final = "267dc0b29505796d6e9ef788bc0e1a9f839e2eaa643df273319b08ff89eaa71c"
_STATEMENTS: Final = {
    "covered_rejection": "7095e375455f77b55d8d4814b261bc5e14b8141a8a9128405e2261cfd4d8ef8a",
    "distinct_operations": "df6e9eb10d419f9654279cd5a59fa321c707d4e9c1e55d0898a48e490ade40a1",
    "observed_coverage": "51c1f3cab35b7f3d6f9a63f36d83177129574730a9f2206ad5e0c14991f01fb3",
    "required_laws": "8980b53636ceb51ca35e6867e276998b9e3af70b173c4e54f267e14ff1d8d66e",
}
_ASSUMED: Final = {
    "observed_coverage": [], "distinct_operations": [],
    "required_laws": sorted([*_ASSUMPTIONS, "compcert.common.Events.external_functions_sem"]),
    "covered_rejection": _CALL_ASSUMPTIONS,
}
_SUCCESS_BINDING: Final = "c88928772eedaefbd7cf4d2e2dba66636886227c109a736c80ef90055e75d95d"
_SUCCESS_UNIT: Final = "efd3c5b6e66d088d540cb570522342f04f69d2ebcafce4f39fcf58a68226ca8b"
_SUCCESS_STATEMENTS: Final = {
    **_STATEMENTS,
    "required_laws": "0ebbed24bf0b587d94313e4528f318bb6bd04fce469d129598a0845daf55e607",
    "covered_payload": "3351170ffb8df255aa30561c53afb29e3bd07317cba0fe9c25d1412da43ab522",
    "covered_success": "59657c9ce058f0d30407f71811fcd1928798d4e35b484c53e216147f1f6fc399",
    "covered_validator": "b849c1aa41b71c46f6430205a7db62bc202dd2bdca81a2fb039d8b208efdcec2",
}

# Proof order. The decision premise covers the reader, caller and loop together.
_FRAGMENTS: Final = {
    "caller": ("operations", "decision", "operation_types"),
    "loop": ("additional_moves", "decision", "loop_operation_types"),
    "decision": ("additional_moves", "decision", "decision_operation_types"),
    "header": ("additional_moves", "header", "header_operation_types"),
    "guards": ("additional_operations", "guards", "guard_operation_types"),
    "disjoint": ("additional_operations", "disjoint", "disjoint_operation_types"),
    "fill": ("additional_operations", "fill", "fill_operation_types"),
    "rejections": ("additional_operations", "rejections", "reject_operation_types"),
}
_SUCCESS_FRAGMENTS: Final = {
    "writer": ("additional_operations", "writer", "writer_operation_types"),
    "copy": ("additional_operations", "copy", "copy_operation_types"),
    "publication": ("additional_operations", "publication", "publication_types"),
}


def _signatures(internal: Record, text: str, *, success: bool) -> dict[str, str]:
    """Read result types from Q39 declarations and argument types from the checked statement trees."""
    registers = _registers(text)
    signatures: dict[str, str] = {}
    # All four moves from the caller observation occur again in the complete loop.
    sections = ("reader", "loop", "decision", "header", "guards", "disjoint", "fill", "rejections")
    if success:
        sections = (*sections, *_SUCCESS_FRAGMENTS)
    for section in sections:
        for node in internal[section]["nodes"]:
            if not node.startswith(("builtin ", "move ")):
                continue
            kind, dest, token, *args = node.split()
            if token in signatures:
                raise ValueError(f"packet Clight repeated observation {token}")
            declared = registers.get(f"${token}_result")
            result = "void" if declared is None else _RESULT_TYPES[declared[1]]
            _match(dest == "-", declared is None, f"{token} result")
            observed = args.pop(0) if kind == "builtin" and section != "guards" else None
            params = [arg.partition("(")[0].partition(":")[2] for arg in args]
            signature = f"{result}({','.join(params)})"
            if observed is not None:
                _match(observed, signature, f"{token} signature")
            signatures[token] = signature
    return signatures


def _inventory(report: Record, dump: bytes, *, success: bool = False) -> Record:
    """Partition every printed builtin using the verified fragment dispatch tables."""
    text = dump.decode("ascii")
    tokens = re.findall(r'builtin builtin\s+"(__vos_typed_[0-9]+_[0-9]+)"\s*\(', text)
    remaining = set(tokens)
    _match([len(tokens), len(remaining)], [report["typed_record"]["operation_count"]] * 2, "coverage dump")
    signatures = _signatures(report["internal_clight"], text, success=success)
    rows: list[Record] = []
    stores = 0
    fragments = {**_FRAGMENTS, **_SUCCESS_FRAGMENTS} if success else _FRAGMENTS
    for group, (field, premise, types) in fragments.items():
        proof = report[group]
        _match(proof["external_call_laws_proved"], False, f"{group} external laws")
        operations = proof[field]
        if group == "disjoint":
            # The proof dispatches on the empty-span flag before the descriptor fields.
            operations = sorted(operations, key=lambda op: op["token"] != _EMPTY_SPAN_TEST)
        for op in operations:
            token = op["token"]
            if token not in remaining or token not in signatures:
                raise ValueError(f"packet Clight missing or repeated operation {token}")
            remaining.remove(token)
            _, owner, number = token.rsplit("_", 2)
            store = op["operation"]["name"] == "store"
            stores += store
            theorem = f"{group}_store_types" if op["primitive"] == "Store8" else types
            row_premise = premise
            if group == "copy" and owner != "63":
                row_premise = "payload"
                theorem = "local_address_types" if op["primitive"] == "FieldAddr" else "payload_operation_types"
            if theorem not in proof["statement_sha256"] or theorem not in proof["theorem_assumptions"]:
                raise ValueError(f"packet Clight missing type evidence for {token}")
            rows.append({
                **op, "function_id": int(owner), "operation_id": int(number),
                "clight_signature": signatures.pop(token), "group": group, "type_theorem": theorem,
                "premise": f"implements_{row_premise}", "trace": "E0", "memory": "store" if store else "preserve",
                "implementation_theorem": None, "law_status": "assumed",
            })
    _match(sorted(signatures), [], "uncovered operations")
    if success:
        _match([len(rows), stores], [314, 31], "success coverage inventory")
    return {
        "rows": rows, "rows_sha256": digest_bytes(_canonical(rows)), "outside_fragment": sorted(remaining),
        "assumed": len(rows), "discharged": 0, "silent_preserving": len(rows) - stores,
        "silent_stores": stores, "external_call_laws_proved": False,
    }


def verify_coverage(report: Record, handoff: Record, dump: bytes, *, success: bool = False) -> None:
    """Bind the operation table to the conditional execution under the [header audit](holdfast_clight_header.py#verify_header)."""
    inventory = _inventory(report, dump, success=success)
    unit = _SUCCESS_UNIT if success else _UNIT
    if holdfast_handoff_census.requires_packet_instance(handoff["git_revision"]):
        unit = holdfast_clight_instance.COVERAGE_UNIT
    assumptions = {**_ASSUMED, **dict.fromkeys(
        ("covered_payload", "covered_success", "covered_validator"), _CALL_ASSUMPTIONS,
    )} if success else _ASSUMED
    _match(report.get("operation_coverage"), {
        **inventory,
        **({"all_five_returns_proved": True} if success else {}),
        "proof_source_sha256": handoff["source_closure"]["tools/toolchain/PacketClightCoverage.v"],
        "binding_sha256": _SUCCESS_BINDING if success else _BINDING,
        "unit_sha256": {"PacketClightCoverage.v": unit},
        "statement_sha256": _SUCCESS_STATEMENTS if success else _STATEMENTS,
        "theorem_assumptions": holdfast_clight_instance.assumptions(handoff, assumptions),
        "conditional_execution_replayed": True, "address_as_move_refused": True, "widened_scrub_refused": True,
    }, "operation coverage")
