# SPDX-License-Identifier: Apache-2.0
"""Compare the Q39 packet expression replay with the retained dump and source audit."""

import json
import re
from collections.abc import Mapping
from typing import Any, Final

from vos import copy_q25bb_client, holdfast_frontend, holdfast_pin, holdfast_q25ba
from vos.receipts import digest_bytes

type Record = Mapping[str, Any]

# The reviewed Q39 dump and source closure fix the declaration order and the
# proof's unprinted identifier inputs. Changes require a new expression review.
_DUMP: Final = "4cae69e9611d9168c14dc55c35a52d7ff31c7ca70e8101403e84fdf82bd370a3"
_COMPILER_SOURCES: Final = "751eb671b43997e5cf1153105d8ed77dcb95156ff408b5ead659016184a62105"
_PREMISES: Final = "cc0b29dab1f3f22449b9cd2607f8cf998c3ecf09fa695ec4a705f4ab23141c2e"
_PROOF: Final = "6ac5bd0effb8db8a45608ebcc84daf4cb1a525e2a67ed77f40c5cb2e55eb836d"
_STATEMENTS: Final = {
    "checksum_addition": "ed53c3f9339941df9d0ef2be2525163a91d75bb4e70a26e11328403f7b19007b",
    "checksum_guards": "7a4daaea65b3ec67ecb6b6ef628c95b4b0613e91a0a019939abafe96c109f85e",
    "checksum_read": "7a2a770bfa08d6c78408b84db4cfa6021cdf6a2e934b19a989b0c62e55bf5155",
    "length_additions": "97a7d0a54ccb804c5c37cf090ca79915b96b2d88bb22f478f706b00835f104c0",
    "length_guards": "685c2ecbb99f9735ae7da9d094fef8a795b9e11512fac0d393562497198c5d1b",
}
_ASSUMPTIONS: Final = [
    "Stdlib.Logic.Classical_Prop.classic",
    "Stdlib.Logic.FunctionalExtensionality.functional_extensionality_dep",
    "Stdlib.Reals.ClassicalDedekindReals.sig_forall_dec",
    "Stdlib.Reals.ClassicalDedekindReals.sig_not_dec",
    "compcert.riscV.Archi.ptr64",
]
_CONTEXT: Final = sorted([
    *_ASSUMPTIONS,
    "Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq",
    "Stdlib.Logic.ProofIrrelevance.proof_irrelevance",
    "compcert.common.AST.COMP.comp_eqb_neq",
    "compcert.common.AST.COMP.comp_eqb_refl",
    "compcert.common.AST.COMP.comp_to_pos_inj",
    "compcert.common.Events.external_functions_properties",
    "compcert.common.Events.external_functions_sem",
    "compcert.common.Events.inline_assembly_properties",
    "compcert.common.Events.inline_assembly_sem",
    "compcert.lib.Axioms.proof_irr",
])

# The private Q39 rebuild binds its source and dependency snapshots, OCaml
# switch, observer, patched driver, link command and both compiler binaries.
_OBSERVER_BUILD: Final = "65f0d886ea30b318718cc21b8148971d84c8be9d3150a4df8abf50f1f78620a3"
_REPRESENTATION_PREMISES: Final = "30eca6fd66a8d2f7fd8944dd424c3fe5732f700a6948b33e877ea3777f1171d7"
_MEMORY_STATEMENTS: Final = {
    "packet_memory": "078c8d94854419f6b6876e417ef9db3e9ed2dbce5b71e0e8fd2901f545dc7cf7",
    "checksum_memory": "bfc1687b577fb7c0bdf6f8206a6c7034e3f34bc76b4a9628dec3c96651e4c038",
    "memory_controls": "7e04621acae7fb3e820d7f35b10a9a973d017adcd99b4276d3ce6a27706ee9de",
}


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _match(actual: object, expected: object, field: str) -> None:
    if _canonical(actual) != _canonical(expected):
        raise ValueError(f"packet Clight {field} differs")


def _verify_inputs(stage: str, report: Record, handoff: Record, sources: Mapping[str, str],
                   premises: str, *, dump: bytes | None = None) -> None:
    """Bind one replay to its reviewed source pins, complete handoff and premises."""
    closure = handoff["source_closure"]
    for name, expected in sources.items():
        _match(closure[f"tools/toolchain/{name}"], expected, f"{stage} source {name}")
    _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), f"{stage} source closure")
    _match(report["producer_revision"], handoff["git_revision"], f"{stage} revision")
    _match(report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"], f"{stage} receipt")
    if dump is not None:
        _match(report["clight_sha256"], digest_bytes(dump), f"{stage} dump")
    _match(digest_bytes(_canonical(report["premises"])), premises, f"{stage} premises")


def _kernel(rocq: Record, coverage: Record, toolchain: Record) -> None:
    _match(digest_bytes(_canonical(rocq["compiler_sources_sha256"])), _COMPILER_SOURCES, "compiler sources")
    _match(rocq["unit_sha256"], {**coverage["rocq"]["unit_sha256"], "PacketClight.v": _PROOF}, "proof units")
    _match(rocq["statement_sha256"], _STATEMENTS, "statements")
    _match(rocq["theorem_assumptions"], dict.fromkeys(_STATEMENTS, _ASSUMPTIONS), "theorem assumptions")
    _match(rocq["context_axioms"], _CONTEXT, "kernel context")
    _match(rocq["rocq_version"], toolchain["rocq"], "prover version")
    for tool in ("rocq", "rocqchk"):
        _match(rocq[f"{tool}_sha256"], toolchain["binary_sha256"][tool], tool)
    for control in ("changed_packet_offset", "reversed_payload_limit", "changed_read_stride", "changed_temporary_id"):
        _match(rocq[f"{control}_refused"], True, control)


# Function and operation numbers identify the reviewed fragments of the read
# helper, checksum loop and validator. The loop step prints before its body.
_READ: Final = 50
_CHECKSUM: Final = 81
_VALIDATOR: Final = 94
_OPERATIONS: Final = {
    _READ: tuple(range(1, 8)),
    _CHECKSUM: (2, 3, 4, 5, 6, 7, 11),
    _VALIDATOR: (44, *range(63, 80)),
}


def _temporary(function: int, operation: int) -> str:
    return f"$__vos_typed_{function}_{operation}_result"


def _registers(text: str) -> dict[str, tuple[int, str]]:
    # Q39 allocates fresh results from atom 178 in this compilation. Each
    # function prepends them, including results outside the proof fragments.
    registers: dict[str, tuple[int, str]] = {}
    for body in text.split("\n{\n")[1:]:
        rows = re.findall(r"register ([^;]+?)(\$__vos_typed_\d+_\d+_result);", body.partition("\n}")[0])
        for ty, name in reversed(rows):
            registers[name] = (178 + len(registers), ty.strip())
    return registers


def _declarations(text: str, report: Record) -> None:
    registers = _registers(text)
    expected: dict[str, Record] = {}
    for function, numbers in _OPERATIONS.items():
        for number in numbers:
            name = _temporary(function, number)
            atom, ty = registers[name]
            kind = "Cap" if ty.endswith("*") else "I64" if ty == "unsigned long long" else "I32"
            op: dict[str, object] = {"name": "move", "payload_kind": kind}
            if (function, number) in ((_READ, 3), (_READ, 6), (_VALIDATOR, 67), (_VALIDATOR, 75)):
                op = {"name": "advance"}
            elif (function, number) in ((_READ, 4), (_READ, 7), (_VALIDATOR, 68), (_VALIDATOR, 76)):
                op = {"name": "load", "payload_kind": kind, "width": 8 if kind == "I64" else 1,
                      "extension": "none" if kind == "I64" else "unsigned"}
            expected[name] = {"function_id": function, "value_id": atom, "kind": kind, "type": ty, "operation": op}
    _match(report["typed_temporaries"], expected, "typed producers")


def _sites(text: str, report: Record, core: Record, lowering: Record) -> None:
    # Locate the expressions independently of the reported offsets. The two
    # extent tests use distinct additions of the same source operand.
    read, checksum, validator = (
        {number: _temporary(function, number) for number in _OPERATIONS[function]}
        for function in (_READ, _CHECKSUM, _VALIDATOR)
    )

    def span(expr: str) -> list[int]:
        start = text.index(expr)
        return [start, start + len(expr)]

    expressions = (
        {
            "bound": f"{checksum[2]} < 4LLU",
            "selected": f"{checksum[3]} < {checksum[4]}",
            "pointers": f"{checksum[5]}, {checksum[6]}",
            "read_offset": f"(long long) ({read[4]} + {read[5]}) * 1LL",
        },
        {
            "widen": f"(unsigned long long) {validator[44]}",
            "limit": f"{validator[63]} > 4LLU",
            "packet_test": f"{validator[69]} > {validator[70]}",
        },
        {"destination_test": f"{validator[77]} > {validator[78]}"},
    )
    additions = holdfast_frontend.packet_additions(core, bytes.fromhex(core["packet_file"]["source_hex"]), reconstruct=True)
    _match(lowering["partial_word_guards"], additions, "lowered guards")
    operands = (checksum[7], validator[65], validator[73])
    consumers = ("holdfast_span_read", "pkt.Length", "dst.Length")
    for index, (site, guard, name, consumer, checks) in enumerate(zip(
        report["sites"], core["guarded_usize_add_sites"], operands, consumers, expressions, strict=True,
    )):
        _match(site, {
            "guard": guard,
            "clight": {
                "site_index": index, "declaration": guard["declaration"], "operand": "i" if index == 0 else "payloadLen",
                "consumer": consumer, "temporary": name, "builtin": name[1:].removesuffix("_result"),
                "span": span(f"4LLU + {name}"), "expression_spans": {key: span(value) for key, value in checks.items()},
            },
            "theorem": "checksum_addition" if index == 0 else "length_additions",
            "guard_theorem": "checksum_guards" if index == 0 else "length_guards",
            **({"read_theorem": "checksum_read"} if index == 0 else {}),
        }, f"guard and expression {index}")


def _typed_record(record: Record, text: str, program: Record, compiler: str, assembly: str) -> None:
    _match(record["preprocessed_sha256"], program["preprocessed_sha256"], "preprocessed input")
    _match(record["stripped_assembly_sha256"], assembly, "stripped assembly")
    _match(record["recorded_assembly_sha256"], "ee86e775e0d13ce5cc5cb56353e0b156f2c003c9ffd1cb62ee0a991a11c85148",
           "labeled assembly")
    _match(record["function_count"], text.count("\n{\n"), "function count")
    operations = text.count("builtin builtin")
    _match([record["operation_count"], record["matched_instruction_count"]], [operations, operations], "typed sites")
    # The command line embeds the compiler path in the source manifest.
    # A relocated compiler needs a reviewed pair of manifest digests.
    _match(compiler, holdfast_pin.DEFAULT_REPLAY_COMPILER, "reviewed compiler path")
    for key, reviewed in (
        ("source_manifest_sha256", "6b1ea9e236f6dbe29af0884cee0b38d951e50b37daf49094639169cf9daed163"),
        ("symbolic_sites_sha256", "1b1e2dcaeb819aadcd1b6509d03b59e5346db0f8b46d35ab61a7976c3253eb80"),
    ):
        _match(record[key], reviewed, key)


def verify(report: Record, qualification: Record, receipt_sha256: str, handoff: Record, dump: bytes) -> None:
    """Check retained expression evidence under the development receipt's premises."""
    try:
        target = qualification["compcert_sail"]
        program, = (row for row in target["programs"] if row["name"] == "first_slice")
        coverage = handoff["local_producers"]["Q25at"]["live_check"]["packet_source_core"]
        core = coverage["core"]
        compiler = handoff["freehold_tools"]["ccomp"]
        _match([report["scope"], report["schema"]], ["holdfast-packet-clight-additions", 1], "scope")
        _match([report["compiler_replayed"], report["proof_replayed"], report["production_admission"],
                report["full_machine_refinement_closed"]], [True, True, False, False], "replay and admission status")
        holdfast_q25ba.validate_missing_deployed_evidence(report, qualification)
        _match(digest_bytes(_canonical(report["premises"])), _PREMISES, "premises")
        _match([report["producer_revision"], qualification["producer_revision"]], [handoff["git_revision"]] * 2, "revision")
        _match([report["receipt_sha256"], handoff["packet_replay"]["receipt_sha256"]], [receipt_sha256] * 2, "receipt")
        _match(report["source_closure_sha256"], digest_bytes(_canonical(handoff["source_closure"])), "source closure")
        _match(report["source_package"], core["source_package"], "source package")
        _match(program["source_sha256"], core["source_package"]["lowered_c_sha256"], "compiled source")
        _match([compiler["sha256"], target["ccomp_sha256"], report["ccomp_sha256"]],
               [copy_q25bb_client.Q39_COMPILER_SHA256] * 3, "compiler")
        _match(program["processes"][1]["command"][0], compiler["path"], "compiler path")
        _match([digest_bytes(dump), report["clight_sha256"], target["clight_sha256"]], [_DUMP] * 3, "dump")
        _match(report["assembly_sha256"], target["asm_sha256"], "assembly")
        text = dump.decode("ascii")
        _typed_record(report["typed_record"], text, program, compiler["path"], target["asm_sha256"])
        _declarations(text, report)
        _sites(text, report, core, qualification["lowering_provenance"])
        _kernel(report["rocq"], coverage, qualification["toolchain"])
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight evidence: {error}") from error


def _observer_nodes(temporaries: Record) -> list[str]:
    """Reconstruct the annotated operations from the reviewed Q39 declaration order."""
    types = {
        "unsigned char": "u8", "unsigned char *": "*u8",
        "struct holdfast_span_byte *": "*struct#1", "unsigned long long": "u64",
    }

    def operand(function: int, operation: int) -> str:
        name = _temporary(function, operation)
        row = temporaries[name]
        return f"{name[1:]}#{row['value_id']}:{types[row['type']]}"

    backing, cursor, offset = (operand(_READ, i) for i in (1, 4, 5))
    bound, index, limit, arena, packet, step = (operand(_CHECKSUM, i) for i in range(2, 8))
    read = f"holdfast_span_read#{_READ}"
    signature = "u8(*u8,*struct#1,u64)"
    loop = f"ComputePacketChecksum#{_CHECKSUM}"
    check = f"PrepareAndValidatePacket#{_VALIDATOR} set"
    nodes = [
        "span 1 cursor:u64 base:u64 length:u64 tag:i32 perm_read:i32 perm_write:i32",
        f"{read} signature {signature}",
        f"{read} builtin __vos_typed_{_READ}_6 {backing} mul:i64(cast:i64(add:u64({cursor},{offset})),1:i64)",
        f"{loop} guard lt:i32({bound},4:u64)",
        f"{loop} guard lt:i32({index},{limit})",
        f"{loop} call {read} {signature} {arena} {packet} add:u64(4:u64,{step})",
        f"{check} cast:u64({operand(_VALIDATOR, 44)})",
        f"{check} gt:i32({operand(_VALIDATOR, 63)},4:u64)",
    ]
    for addition in (65, 73):
        total, length = (operand(_VALIDATOR, addition + i) for i in (4, 5))
        nodes.append(f"{check} add:u64(4:u64,{operand(_VALIDATOR, addition)})")
        nodes.append(f"{check} gt:i32({total},{length})")
    return nodes


def verify_representation(report: Record, clight: Record, handoff: Record) -> None:
    """Join the private observer and memory audit to the verified expression replay."""
    try:
        closure = handoff["source_closure"]
        _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "representation source closure")
        _match(digest_bytes(_canonical(report["premises"])), _REPRESENTATION_PREMISES, "representation premises")
        _match({key: value for key, value in report.items() if key not in ("internal_clight", "memory")}, {
            **clight, "scope": "holdfast-packet-clight-representation", "premises": report["premises"],
        }, "representation expression replay")

        internal = report["internal_clight"]
        build = internal["build"]
        _match(digest_bytes(_canonical(build)), _OBSERVER_BUILD, "observer build")
        _match(build["compiler_sha256"], clight["ccomp_sha256"], "observer compiler")
        _match(build["observer_sha256"], closure["tools/toolchain/PacketObserver.ml"], "observer source")
        nodes = _observer_nodes(clight["typed_temporaries"])
        _match(internal, {
            "build": build, "span_tag": 1, "operand_count": 16, "nodes": nodes,
            "nodes_sha256": digest_bytes(("\n".join(nodes) + "\n").encode("ascii")),
            "refused_observations": ["signed_sum", "unsigned_displacement", "wrong_span_tag", "narrow_comparison"],
        }, "internal observations")
        _match(report["memory"], {
            "unit_sha256": {"PacketClightMemory.v": closure["tools/toolchain/PacketClightMemory.v"]},
            "statement_sha256": _MEMORY_STATEMENTS,
            "theorem_assumptions": dict.fromkeys(_MEMORY_STATEMENTS, _ASSUMPTIONS),
            "context_axioms": _CONTEXT, "shifted_store_refused": True,
        }, "memory proof")
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError) as error:
        raise ValueError(f"malformed packet Clight representation: {error}") from error
