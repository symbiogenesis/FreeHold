# SPDX-License-Identifier: Apache-2.0
"""Recover the external laws required by the [Clight rejection path](holdfast_clight_reject.py#verify_rejections)."""

import re
from typing import Final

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


def _signatures(internal: Record, text: str) -> dict[str, str]:
    """Read result types from Q39 declarations and argument types from the checked statement trees."""
    registers = _registers(text)
    signatures: dict[str, str] = {}
    # All four moves from the caller observation occur again in the complete loop.
    for section in ("reader", "loop", "decision", "header", "guards", "disjoint", "fill", "rejections"):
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


def _inventory(report: Record, dump: bytes) -> Record:
    """Partition every printed builtin using the verified fragment dispatch tables."""
    text = dump.decode("ascii")
    tokens = re.findall(r'builtin builtin\s+"(__vos_typed_[0-9]+_[0-9]+)"\s*\(', text)
    remaining = set(tokens)
    _match([len(tokens), len(remaining)], [report["typed_record"]["operation_count"]] * 2, "coverage dump")
    signatures = _signatures(report["internal_clight"], text)
    rows: list[Record] = []
    stores = 0
    for group, (field, premise, types) in _FRAGMENTS.items():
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
            theorem = "fill_store_types" if group == "fill" and store else types
            if theorem not in proof["statement_sha256"] or theorem not in proof["theorem_assumptions"]:
                raise ValueError(f"packet Clight missing type evidence for {token}")
            rows.append({
                **op, "function_id": int(owner), "operation_id": int(number),
                "clight_signature": signatures.pop(token), "group": group, "type_theorem": theorem,
                "premise": f"implements_{premise}", "trace": "E0", "memory": "store" if store else "preserve",
                "implementation_theorem": None, "law_status": "assumed",
            })
    _match(sorted(signatures), [], "uncovered operations")
    return {
        "rows": rows, "rows_sha256": digest_bytes(_canonical(rows)), "outside_fragment": sorted(remaining),
        "assumed": len(rows), "discharged": 0, "silent_preserving": len(rows) - stores,
        "silent_stores": stores, "external_call_laws_proved": False,
    }


def verify_coverage(report: Record, handoff: Record, dump: bytes) -> None:
    """Bind the operation table to the conditional execution under the [header audit](holdfast_clight_header.py#verify_header)."""
    _match(report.get("operation_coverage"), {
        **_inventory(report, dump),
        "proof_source_sha256": handoff["source_closure"]["tools/toolchain/PacketClightCoverage.v"],
        "binding_sha256": _BINDING, "unit_sha256": {"PacketClightCoverage.v": _UNIT},
        "statement_sha256": _STATEMENTS, "theorem_assumptions": _ASSUMED,
        "conditional_execution_replayed": True, "address_as_move_refused": True, "widened_scrub_refused": True,
    }, "operation coverage")
