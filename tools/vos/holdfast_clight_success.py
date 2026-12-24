# SPDX-License-Identifier: Apache-2.0
"""Check the Clight header writes, payload copy, and published read-only view."""

import re
from typing import Final

from vos.holdfast_clight import _ASSUMPTIONS, _DUMP, Record, _match
from vos.holdfast_clight_caller import _POINTER
from vos.holdfast_clight_read import _CALL_ASSUMPTIONS
from vos.receipts import digest_bytes

_OBSERVATIONS: Final = {
    "writer": "9ee35bf0816d7fec3035af8edecaf82e149a16350072aca571f26c850620e0ed",
    "copy": "40c91c8dd5fddee638755eca398e206b3cdd5d99e47ea7cc475eee5d319ed12a",
    "publication": "0aa53cef2edab8d35922fb54221ee3a990601fb98845e1fce8eb1313bb9b4538",
}
_OBSERVATION_CONTROLS: Final = {
    "writer": ["cursor", "stride", "store_address", "wrong_destination", "call_target", "duplicated_index",
               "computed_checksum", "missing_call", "adjacency"],
    "copy": ["loop_guard", "read_from_destination", "store_to_source", "skipped_byte", "wrong_slice",
             "shifted_window", "copy_extent", "unbound_count", "call_target"],
}
_LABELS: Final = {
    "writer": ("Write", ("writer_execution", "header_writes", "framing_to_payload"), "writer_store_types", [
        "duplicated_index_refused", "flags_as_checksum_refused", "framing_to_payload_proved",
    ], ["payload_execution_proved", "success_exit_proved"]),
    "copy": ("Copy", ("prefix_call", "prefix_execution", "payload_steps", "payload_execution", "framing_to_publication"),
             "copy_store_types", [
        "read_from_destination_refused", "aliased_slice_refused", "prefix_loop_proved",
        "temporary_descriptors_released", "framing_to_publication_proved", "slice_execution_required",
    ], []),
    "publication": ("Publish", ("slice_contract", "success_return", "framing_to_success"), "", [
        "shifted_slice_refused", "misdirected_freeze_refused", "slice_execution_proved",
        "publication_from_copy_exit_proved",
    ], []),
}
_TYPES: Final = {
    "writer": ("writer_operation_types",),
    "copy": ("copy_operation_types", "payload_operation_types", "local_address_types"),
    "publication": ("publication_types", "published_result"),
}
_EQUALITIES: Final = {
    "writer": ("observed_writer", "observed_header_writes", "observed_writer_operations"),
    "copy": ("observed_prefix", "observed_payload", "observed_payload_call", "observed_copy_operations"),
    "publication": ("observed_slice", "observed_publication", "observed_publication_ops"),
}
_SOURCES: Final = {
    "writer": "c49d0a3f17cff75f8428e452f2fb33682d42403b81f4659954d257cbbebc0559",
    "copy": "1ab80d31c58b1a5e489df04cea208019dcc568df1796437717acb2f0d9805c02",
    "publication": "16733be280814b19c0ec89a1ed1b8c5a36ae4cf9748b68d577d7eb1e6eaf898b",
}
_AUDIT_IDENTITIES: Final = {
    "writer": ("e371663b42a3f50a600c1710310505e580d067f4e923951e3433fc7fabeb2c46",
               "b3c67d47de306076ba8b9cfadf9a2d94e73abdabb101302e271ad54f5c1fa53f"),
    "copy": ("d9b4e750a165d46b31f4ea836c0ef58122c7c09c7e0fca4f56f55762804406c5",
             "211c40940785503e6bea98468ad2a20e5be3136af9af8c018a68aa8ccf929f0e"),
    "publication": ("4454f04e0a69d240bc3eb65f6ba045ed4c11d976606fc3c6e79f9da70cea6d39",
                    "00effa340660720c52ef6b62f699c6613ce06a0fafb08e1a8cbb759a61c6b558"),
}
_LOCAL_ADDRESSES: Final = {"__vos_typed_77_1", "__vos_typed_77_4", "__vos_typed_77_8", "__vos_typed_77_9"}
_VIEW_ADDRESS: Final = "__vos_typed_94_147"


def _operation(group: str, token: str, signature: str) -> dict[str, object]:
    """Distinguish address creation, typed reads and typed writes from register moves."""
    result, parameters = signature[:-1].split("(")
    operation: dict[str, object]
    if token in _LOCAL_ADDRESSES or token == _VIEW_ADDRESS:
        primitive = "Address" if group == "publication" else "FieldAddr"
        operation = {"name": "address"}
    elif ",i64" in parameters:
        primitive = "Offset" if group == "publication" else "Advance"
        operation = {"name": "advance"}
    elif result == "void" or parameters.startswith("*") and not result.startswith("*"):
        store = result == "void"
        kind = parameters.split(",")[1] if store else result
        payload, width, extension, load, write = {
            "u8": ("I32", 1, "unsigned", "Load8", "Store8"),
            "u64": ("I64", 8, "none", "LoadWord" if group == "publication" else "Load64", "StoreWord"),
            "i32": ("I32", 4, "none", "LoadFlag", "StoreFlag"),
        }[kind]
        primitive = write if store else load
        operation = {"name": "store" if store else "load", "payload_kind": payload, "width": width}
        if not store:
            operation["extension"] = extension
    else:
        kind, primitive = (
            ("Cap", "Ptr" if group == "publication" else "MoveCap") if result.startswith("*")
            else ("I64", "Long" if group == "publication" else "Move64") if result == "u64"
            else ("I32", "Move32")
        )
        operation = {"name": "move", "payload_kind": kind}
    return {"token": token, "primitive": primitive, "operation": operation}


def _operations(group: str, nodes: list[str], dump: str) -> list[dict[str, object]]:
    """Match success operations to the independently retained stock compiler output."""
    expected = []
    for node in nodes:
        if node.startswith("builtin "):
            _, _, token, signature, *_ = node.split()
            if re.search(rf'builtin builtin\s+"{token}"\s*\(', dump) is None:
                raise ValueError(f"packet Clight success missing builtin {token}")
            expected.append(_operation(group, token, signature))
    if group == "publication":
        return expected
    # The generated proof takes the byte-store premise after the prefix/writer
    # operation table. Local address laws follow the payload move premises.
    if group == "writer":
        return sorted(expected, key=lambda row: row["primitive"] == "Store8")
    return sorted(expected, key=lambda row: (
        row["primitive"] == "FieldAddr", not str(row["token"]).startswith("__vos_typed_63_"),
        row["primitive"] == "Store8",
    ))


def _theorem_assumptions(group: str) -> dict[str, list[str]]:
    _, execution, store, _, _ = _LABELS[group]
    assumptions = {
        **dict.fromkeys(_EQUALITIES[group], []),
        **dict.fromkeys(_TYPES[group], _ASSUMPTIONS),
        **dict.fromkeys(execution, _CALL_ASSUMPTIONS),
    }
    if store:
        assumptions[store] = _POINTER
    return assumptions


def verify_success(report: Record, handoff: Record, dump: bytes) -> None:
    """Check the success proofs' frozen observations, assumptions and refusal controls."""
    _match(digest_bytes(dump), _DUMP, "success dump")
    try:
        for group, (suffix, _, _, positive, negative) in _LABELS.items():
            proof = report[group]
            observed = report["internal_clight"][group]
            nodes = observed["nodes"]
            digest = digest_bytes(("\n".join(nodes) + "\n").encode("ascii"))
            _match(digest, _OBSERVATIONS[group], f"{group} observer digest")
            _match(observed, {
                "nodes": nodes, "nodes_sha256": digest,
                **({"refused_observations": _OBSERVATION_CONTROLS[group]} if group in _OBSERVATION_CONTROLS else {}),
            }, f"{group} observations")
            unit = f"PacketClight{suffix}.v"
            source = handoff["source_closure"][f"tools/toolchain/{unit}"]
            _match(source, _SOURCES[group], f"{group} committed source")
            _match(proof["proof_source_sha256"], source, f"{group} proof source")
            binding, generated = _AUDIT_IDENTITIES[group]
            _match(proof["binding_sha256"], binding, f"{group} generated binding")
            _match(proof["unit_sha256"], {unit: generated}, f"{group} proof unit")
            _match(proof["nodes_sha256"], digest, f"{group} proof observations")
            _match(proof["additional_operations"], _operations(group, nodes, dump.decode("ascii")),
                   f"{group} operations")
            _match(proof["theorem_assumptions"], _theorem_assumptions(group), f"{group} assumptions")
            _match(sorted(proof["statement_sha256"]), sorted(proof["theorem_assumptions"]), f"{group} statements")
            if not all(re.fullmatch("[a-f0-9]{64}", digest) for digest in proof["statement_sha256"].values()):
                raise ValueError(f"packet Clight {group} has malformed statement digests")
            for label in positive:
                _match(proof[label], True, label)
            for label in [*negative, "external_call_laws_proved"]:
                _match(proof[label], False, label)
            if group == "publication":
                _match(proof["nodes"], nodes, "publication proof nodes")
    except (KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight success: {error}") from error
