# SPDX-License-Identifier: Apache-2.0
"""Check the specialized packet semantics against the stock Q39 decision and the printed program."""

import re
from typing import Final

from vos import holdfast_handoff_census
from vos.holdfast_clight import _ASSUMPTIONS, _CONTEXT, Record, _canonical, _match, _registers
from vos.holdfast_clight_caller import _POINTER
from vos.receipts import digest_bytes

MODULES: Final = ("PacketClightOperations", "PacketClightEntry", "PacketClightProgram", "PacketClightRealization")
SOURCES: Final = (
    *(f"{module}.v" for module in MODULES), "PacketClightInstance.v", "PacketProgram.ml",
    "packet_clight.py", "packet_clight_instance.py", "packet_clight_program.py", "proofenv.py", "solver_ledger.py",
)
PREMISES: Final = "57d0005a3af85c3ea1166a2b3e757cc609e0e6db9173c11426347809d0fc25c2"
OBSERVER: Final = "1e0175b009e2ba85d596ee784db73c582c91cae2c82d0be0e4e01d6e2b7f6d38"
BINARY: Final = "41210aefe63f9a9c59d8bf9aa806c087558f4b6b5c38274a44022679dc625c32"
COVERAGE_UNIT: Final = "63971f32a4e22288f0f278c6fe62b1c1d82e585c0367b5c64e12de49c8125470"
_ORIGINAL: Final = "be7ded72bb623a153bf8b25cb6eb998c3c159fe8e5da79c8c6c1441fd3d36650"
_SPECIALIZED: Final = "739ec94960b0e703fab59d85db9ff3c9466262fffc072381c0609a30c78407a1"
_DEFINITIONS: Final = "4ddb4951b6a60d2ecf8092d021e9cb6a84924924dcdb7fc856298479032a5c5f"
_PROGRAM: Final = "cbf6a853af224ba70578b018478d986c05704e884c2a5830b0a329d66bbcc09e"
_FUNCTIONS: Final = [50, 52, 55, 56, 57, 60, 63, 77, 81, 94]
_REPLACED: Final = sorted(
    f"compcert.common.Events.{family}_{part}"
    for family in ("external_functions", "inline_assembly") for part in ("sem", "properties")
)
CONTEXT: Final = [name for name in _CONTEXT if name not in _REPLACED]

_ENTRY: Final = {
    "entry_controls": "efbaada25a32b0d30a93aa673982733b9cc18a17260b94041d088724e8dda603",
    "entry_descriptors": "046a63b610a8c2c4d02d784f9544d038ef8a71ddc74fb84e5b34c69348a82bbf",
    "entry_memory": "a3c08c53d5898263e27bd40c7e41858ae5b773064ae5bc9248163b5a56b27f80",
    "fresh_arena": "a99a7583c30f35d69736dcaa8ac57dcfb53c9736a566b8ac40b4400c43b6d3b7",
    "guarded_validator": "38d289453db5d422f4ea708227746f209bba3ee7d298c4b5372c741ca993580f",
}
_PROGRAM_STATEMENTS: Final = {
    "observed_disjoint_temps": "85f50b20cfb01595cde8fab748527aef1576df8e01f8aec799b6bf1f7d8e8dd0",
    "observed_program": "e678ea0c21281cf5d2703d6894dc80ecfb997d927c0c1dfde9b03cecf308bfca",
    "observed_validator": "186e668286e71e19c5142de6d752142ef6be4c4ce5e63cf1f967162dcb805932",
    "program_lookup": "c15fcaf5d40d48227cc3ad06545075ba7dce237641fb89f1a622e4231cc54a0d",
    "program_validator": "464e117859e8171eb8356bca63c04f02388a1752264bb2230550072b5a438f27",
    "projection_controls": "ef3bc3ae1dd7c00db959b34c0ef331ce24356056bc02d1e373e15db31c9e6cca",
    "span_layout": "42c21b94df7072216fb2c5ad486cccfec9320e8b8fb56301aeac8551151465cf",
    "span_size": "4f7e621a0081626ba1e609fd68c00ad7b0ea4cefeaaf88d5f33ee328d1fab7d8",
}
_OPERATIONS: Final = {
    "dispatch_domain": "05637be7b62547a88a289ce1c543f5e0967aaf1ad8e2cd63b95dda42f0843556",
    "dispatch_execution": "5056d221924800a3fdcb7afdcacddd406bf0922cc1f00e53e660e2a45160f5c7",
    "dispatch_properties": "cd4b5ddab65b9007d5e38f6d167734b1f5cca624acacdf348ec94ddb0f64b3e6",
    "dispatch_site": "d5f43c76d0ab4ec122a6d0b7b55b14b32a1f76cb202e52dc71ea351810be1dea",
    "exact_signatures": "3ff857e487c7536bffadf456edcb16915bfdafb7d2308e1c3e194117824ab034",
    "installed_operations": "dcc45158df1b2acb30004623e00dde0980c7b35e901ee5558b6b4862c0fbc49a",
    "modeled_operations": "60fe5cd35f653c3e9d44a455eb82007aad2729979a325a5db424816e87b5df88",
    "observed_instructions": "2c98c9a9343d684e3f45d2657620cf5be3dcd79fa22b46665c3dcc1b1cf94587",
    "operation_controls": "cc106d9a9c1db118ea4a7cc400627c045ae788fe970706400d7692e07553489e",
    "operation_properties": "83e1dc0185dca52795883a15c1f39ad68b63f341d91eaa122e21e047d86dade4",
    "typed": "14d398edbddc050e22dc4010d935b04772c483d5afa25dc223a7bdf234002862",
}
_REALIZATION: Final = {
    "exact_dispatch": "8ac034ef6d592ccd8e659f8fa9597037284cc520c8ce634a21850a6bddfa7fd9",
    "exact_execution": "73e108dd998b0152eef008cc4e1c49111d37ee5ab023e5c00c561841176e0d21",
    "exact_lookup": "bb602a6c1526f4cc56af5e70ca696769abe174148ddd2538c2fe94d6009a4ad5",
    "instance_controls": "5131e7157fb9e913d0f3f120db794399ba9b3c74dca1bf869781c2822744d2c0",
    "instance_validator": "f61569a2e4566a98f32bb6f79433d491e0ac213432f9a2572881524617f743ef",
    "realized_dispatch": "811c97f54aa98bd681d4fd35aad67966e6edefb75d8aa88a46f155336011a201",
    "realized_operations": "3c81e9bf98f5154f5804e864ff28480546db241e9073836b00954101f500c6d3",
    "realized_sites": "1e18cb48ed06909aaf31649c3b61059d273502bcc48d1d6125b2170c93f520a9",
    "recorded_store": "edc5b664196b52c32b34f1087764ee5903b8c93b4deb501b41e93a69cd4f12c7",
}


def _specialized(expected: Record) -> Record:
    return {
        theorem: [name for name in names if name not in _REPLACED]
        for theorem, names in expected.items()
    }


def assumptions(handoff: Record, expected: Record) -> Record:
    """Only the joint instance discharges the two external semantics and their properties."""
    if holdfast_handoff_census.requires_packet_instance(handoff["git_revision"]):
        return _specialized(expected)
    return expected


def specialize(decision: Record) -> Record:
    """Predict the precise delta from the independently verified stock decision replay."""
    # Check the HoldFast proof switch separately from the contained compiler build.
    _match(decision["rocq"]["rocq_version"], "The Rocq Prover, version 9.3.1\ncompiled with OCaml 5.5.2",
           "instance proof switch")
    sources = decision["rocq"]["compiler_sources_sha256"]
    _match(sources["common/Events.v"], _ORIGINAL, "original Events source")
    _match(decision["decision"]["context_axioms"], _CONTEXT, "decision kernel context")
    expected = dict(decision)
    for section in ("execution", "caller", "loop", "decision"):
        proof = decision[section]
        expected[section] = {**proof, "theorem_assumptions": _specialized(proof["theorem_assumptions"])}
    expected["rocq"] = {
        **decision["rocq"],
        "compiler_sources_sha256": {**sources, "common/Events.v": _SPECIALIZED},
    }
    return expected


def _instruction(signature: str, address: bool) -> str:
    """Recover the dispatcher instruction from the complete observer's types and address expressions."""
    result, _, params = signature.partition("(")
    if result.startswith("*"):
        if params == f"{result})":
            return "Pointer true" if address else "Pointer false"
        if params.startswith("*") and params.endswith(",i64)"):
            return "Adjust"
    return {
        "u8(u8)": "Word32 true", "i32(i32)": "Word32 false", "u64(u64)": "Word64",
        "u8(*u8)": "Read Mint8unsigned", "i32(*i32)": "Read Mint32", "u64(*u64)": "Read Mint64",
        "void(*u8,u8)": "Write Mint8unsigned", "void(*i32,i32)": "Write Mint32", "void(*u64,u64)": "Write Mint64",
    }[signature]


def _calls(text: str) -> list[tuple[int, str, int]]:
    """Resolve ordered call targets and result registers independently in the stock dump."""
    bodies: dict[int, str] = {}
    definitions: dict[str, int] = {}
    for block in text.split("\n}\n"):
        signature, _, body = block.partition("\n{\n")
        first = re.search(r"__vos_typed_(\d+)_", body)
        if first and (owner := int(first[1])) in _FUNCTIONS:
            name = signature.rsplit("\n", 1)[-1].partition("(")[0].split()[-1]
            definitions[name] = owner
            bodies[owner] = body
    _match(list(definitions.values()), _FUNCTIONS, "printed definition order")
    names = "|".join(map(re.escape, definitions))
    pattern = re.compile(rf"(?:\$(\d+)\s*=\s*)?\b({names})\s*\(")
    return [
        (owner, dest or "-", definitions[target])
        for owner, body in bodies.items() for dest, target in pattern.findall(body)
    ]


def _instructions(nodes: list[str], rows: list[Record], dump: bytes) -> dict[str, str]:
    """Join each whole-function builtin to its printed temporary and independently checked fragment."""
    body = "\n".join(nodes) + "\n"
    _match(nodes, body.splitlines(), "program node boundaries")
    _match(digest_bytes(body.encode("ascii")), _PROGRAM, "complete program")
    _match(nodes[0], "span 1 40 8 #2:u64 #3:u64 #4:u64 #5:i32 #6:i32 #7:i32", "span layout")
    text = dump.decode("ascii")
    registers = _registers(text)
    calls: list[tuple[int, str, int]] = []
    remaining = {row["token"]: row for row in rows}
    functions: list[int] = []
    addresses: set[str] = set()
    instructions: dict[str, str] = {}
    for node in nodes:
        if node.startswith("function "):
            _, owner, compartment, _ = node.split()
            _match(compartment, "48", "function compartment")
            functions.append(int(owner))
            addresses.clear()
        elif node.startswith("invoke "):
            _, dest, target, *_ = node.split()
            calls.append((functions[-1], dest, int(target.removeprefix("#"))))
        elif node.startswith("builtin "):
            _, dest, token, signature, operand, *_ = node.split()
            row = remaining.pop(token)
            register = registers.get(f"${token}_result")
            _match([functions[-1], signature, dest], [
                row["function_id"], row["clight_signature"], str(register[0]) if register else "-",
            ], f"program builtin {token}")
            # A span address is either a local descriptor or the PayloadView
            # field reached through the preceding result-object adjustment.
            if signature == "*struct#1(*struct#8,i64)":
                addresses.add(f"#{dest}:*struct#1")
            address = signature == "*struct#1(*struct#1)" and (operand.startswith("&") or operand in addresses)
            _match(address, row["operation"]["name"] == "address", f"address materialization {token}")
            instructions[token] = _instruction(signature, address)
    _match(functions, _FUNCTIONS, "program definition order")
    _match(calls, _calls(text), "program calls")
    _match([sorted(remaining), len(instructions)], [[], len(rows)], "program coverage")
    return instructions


def verify_instance(report: Record, handoff: Record, dump: bytes) -> None:
    """Bind the entry state, program and realized dispatcher to the same checked operation rows."""
    closure = handoff["source_closure"]
    _match(closure["tools/opam/rocq.lock"], "e5cda33161c3322b32ed4249b4d65c874df3c1c9029bd90a1ca904468b65af02",
           "instance proof lock")
    coverage = report["operation_coverage"]
    rows = coverage["rows"]
    digest = coverage["rows_sha256"]
    nodes = report["program"]["nodes"]
    instructions = _instructions(nodes, rows, dump)
    entry = closure["tools/toolchain/PacketClightEntry.v"]
    _match(report["entry"], {
        "proof_source_sha256": entry, "unit_sha256": {"PacketClightEntry.v": entry},
        "statement_sha256": _ENTRY, "theorem_assumptions": dict.fromkeys(_ENTRY, _ASSUMPTIONS),
        "caller_memory_from_history_proved": True, "changed_packet_permission_refused": True,
        "changed_shared_byte_refused": True, "installed_caller_proved": False,
    }, "entry memory")
    _match(report["program"], {
        "proof_source_sha256": closure["tools/toolchain/PacketClightProgram.v"],
        "unit_sha256": {"PacketClightProgram.v": "ca16cdb6e2da0ca621c2e41d782e0928fc48f0379ccb3b710f07e1697f9adc7e"},
        "binding_sha256": "072d4ae4fd7e429ab3189039b3ab395f03a1307cdf6be382190aaa0b973a2901",
        "statement_sha256": _PROGRAM_STATEMENTS, "theorem_assumptions": {
            "program_lookup": _POINTER, "span_size": _POINTER, "span_layout": _ASSUMPTIONS,
            "projection_controls": _POINTER, "program_validator": _ASSUMPTIONS,
            "observed_program": [], "observed_disjoint_temps": [], "observed_validator": _ASSUMPTIONS,
        },
        "nodes": nodes, "nodes_sha256": _PROGRAM, "function_ids": _FUNCTIONS, "compartment": 48,
        "rows_sha256": digest, "complete_function_equality_proved": True, "span_layout_proved": True,
        "shadowed_definition_refused": True, "wrong_permission_member_refused": True,
        "redirected_checksum_refused": True, "inserted_statement_refused": True,
        "qualified_compiler_correspondence_proved": False,
    }, "program proof")

    # The private build places the primitive definitions in Events. The remaining
    # proof source and its generated dispatch table have separate identities.
    _match(report["operation_model"], {
        "proof_source_sha256": "06e08a00fd38b6c5dbb6d9a08e6b69b2ab26d67e61ffb953d96d09551b86aea3",
        "unit_sha256": {"PacketClightOperations.v": "f83f61b17df0c8cf25f5f4f5a81b56f067b22bc374d089df87b9d0bac74a89b4"},
        "binding_sha256": "a2f3734fe6a06ae2b6f892d753d732fb335375f1ec9ff4da77931e55a1a000e9",
        "statement_sha256": _OPERATIONS, "theorem_assumptions": {
            **dict.fromkeys(_OPERATIONS, _ASSUMPTIONS), "exact_signatures": [], "observed_instructions": [],
        },
        "rows_sha256": digest, "instructions": instructions, "modeled": len(rows),
        "compcert_properties_proved": True, "evaluator_equivalence_proved": True,
        "external_call_laws_proved": False, "local_pointer_move_refused": True, "widened_store_refused": True,
    }, "operation model")
    _match(report["instance"], {
        "unit_sha256": {"PacketClightRealization.v": closure["tools/toolchain/PacketClightRealization.v"]},
        "statement_sha256": _REALIZATION, "theorem_assumptions": {
            **dict.fromkeys(_REALIZATION, _ASSUMPTIONS), "exact_lookup": [], "realized_sites": [], "recorded_store": [],
        },
        "original_events_sha256": _ORIGINAL, "specialized_events_sha256": _SPECIALIZED,
        "definitions_sha256": _DEFINITIONS, "instructions_sha256": digest_bytes(_canonical(instructions)),
        "rows_sha256": digest, "discharged": len(rows), "replaced_assumptions": _REPLACED,
        "inline_assembly_refused": True, "unknown_token_refused": True, "wrong_width_refused": True,
        "machine_effects_proved": False,
    }, "specialized instance")
