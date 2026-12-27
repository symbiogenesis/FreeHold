# SPDX-License-Identifier: Apache-2.0
"""Check the Clight header writes, payload copy, and published read-only view."""

import re
from typing import Final

from vos import holdfast_clight_instance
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
_STATEMENTS: Final = {
    "writer": {
        "observed_writer": "c76e0508bb2efa9c2067e2533b3d0f7b68e9173b0d3312b44c047a0bedf3bea2",
        "observed_header_writes": "7df2f6e6cbfffc0ed5c40486c11d973cf3ec7881b5899ba626703747bfa407c8",
        "observed_writer_operations": "ce31443dd4af8038d1e358609a35d5a4592180238381e2aaed328e74b57883c3",
        "writer_operation_types": "fbcda3bb3606c94473d3aefef97d716b07b53426fe4ac58357ac75cf43225067",
        "writer_store_types": "684440cd261b8d87271be8e79bfb3cbb03b348724219af0fd92a720f4e545921",
        "writer_execution": "d26f9322d5247f79383c11e2a984d5e630f3a74d418efbb80bba71260661eb61",
        "header_writes": "53a14d87ea2b54d53bb5dab1f34e29d8e9deeaa51fec13ca8fed9add2b0e2352",
        "framing_to_payload": "bd06d61b134b10cf79549c5c65dbedf7fdafd84d7b646d6a283d2b7bb0db6a0e",
    },
    "copy": {
        "observed_prefix": "5a2d8fc206cd650444a01a5d6e87b1844c573f1d35b0c94401e949798cd5819b",
        "observed_payload": "96c85279aa5b7b5268e749904b468d5df00c2cc92f9197b235e6675c09ad31f9",
        "observed_payload_call": "2359465c29de75a55adf7c633455f3213743cbdfee3f915d65dcbfa876854aa5",
        "observed_copy_operations": "87adcde0d046ddb9f353fba59961e958d7d67d07d9913a2945c56a61e7b0ae7c",
        "copy_operation_types": "69a1fce2c7eb8245bd65ad8cd7993185daeb01dd9dc47d018531739e8f9af33f",
        "copy_store_types": "d325d6f8703b0be96b8036c3fd945747972a9a898e5c8b68c8eaef9bc953caac",
        "payload_operation_types": "80d3e849d9ebbaf021960c64d197d3468737d6a205dffe37a87ecbbf44e1c406",
        "local_address_types": "814f954b091ad35a6b7d46931bf06b1a410700c02618d8422981b48d0e1e0ce1",
        "prefix_execution": "944ba42452ccb6a8d9701ef6d3766315761be3f5189cc2683dc49133171e94b0",
        "prefix_call": "6ea7f21458dc14128f514b46a1b87ea5cc3c929a807c35f01ca01dc79bad7aa8",
        "payload_steps": "725fde307e03bfb6813f69b4a1da8518f0e89104ee1da7003d2e66e35e8f7ba6",
        "payload_execution": "422a3813cddd76707ab7ccd7f0f83d76aa5b123ce7fe07f2e49695b8a90278d3",
        "framing_to_publication": "ff4ee61e1d4d664e943a02d9c0d49b3b2b4bbcf74baaa0804b685387d033bdfd",
    },
    "publication": {
        "observed_slice": "d49997fe5c818c290467f7698d730430c870d9b80335dbf34faa2db944a46e92",
        "observed_publication": "1340a60e20b9958737b0da2e03883caa313d00cdb4013e00d915aa7223a69ec8",
        "observed_publication_ops": "b5a72abc79fee48e4d7ddb3ff376e28d88be1e80028fc66988f42f29bd34a474",
        "publication_types": "4fb4888b09d436f82ac085b81f99dcbfa9a9a51ab886955609d49bd75cd9f4e4",
        "slice_contract": "f02128068fd2496a7f352480d37df449bfa629496daaf66605c9c340d3be79a0",
        "published_result": "15715c5621292faf5a87ca762f9baf238b213c3655b6b04641683d9f1fd9cd4e",
        "success_return": "1fe2cf3c97f5841ced997539307a21886ada1ea07ec633931cc3419f26f14ea9",
        "framing_to_success": "b3e0f62cb45a0e14347354f4c23e3a220c2826f1f17c9044b79bd39b247ffa27",
    },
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
    elif result == "void" or (parameters.startswith("*") and not result.startswith("*")):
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
    assumptions: dict[str, list[str]] = {name: [] for name in _EQUALITIES[group]}
    assumptions.update(dict.fromkeys(_TYPES[group], _ASSUMPTIONS))
    assumptions.update(dict.fromkeys(execution, _CALL_ASSUMPTIONS))
    if store:
        assumptions[store] = _POINTER
    return assumptions


def verify_success(report: Record, handoff: Record, dump: bytes) -> None:
    """Check the success proofs' frozen observations, assumptions and refusal controls."""
    _match(digest_bytes(dump), _DUMP, "success dump")
    text = dump.decode("ascii")
    try:
        for group, (suffix, _, _, positive, negative) in _LABELS.items():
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
            binding, generated = _AUDIT_IDENTITIES[group]
            _match(report[group], {
                "proof_source_sha256": source, "binding_sha256": binding, "unit_sha256": {unit: generated},
                "nodes_sha256": digest, "additional_operations": _operations(group, nodes, text),
                "theorem_assumptions": holdfast_clight_instance.assumptions(handoff, _theorem_assumptions(group)),
                "statement_sha256": _STATEMENTS[group],
                **dict.fromkeys(positive, True), **dict.fromkeys([*negative, "external_call_laws_proved"], False),
                **({"nodes": nodes} if group == "publication" else {}),
            }, f"{group} proof audit")
    except (KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight success: {error}") from error
