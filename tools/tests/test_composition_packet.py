# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone protected packet assembly, guard verification, and raw-entry exclusion."""

import hashlib
import json
import re
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import composition_packet, dialect
from vos.corpus import find_root

INDEPENDENT_CASES = True
ROOT = find_root()
CONFIG_PATH = ROOT / "model" / "config" / "verifiedos.json"
CALL_LAYOUT_PATH = ROOT / composition_packet.CALL_LAYOUT_REL
REVISION = "5a1cc2b1ccf992a69953a3905a4323eb1b74c872"


def _expect_packet_error(pattern: str, fn: Callable[[], object], label: str) -> None:
    try:
        fn()
    except composition_packet.PacketPackageError as exc:
        ensure(
            re.search(pattern, str(exc)) is not None,
            f"{label}: expected error matching {pattern!r}, got {exc!s}",
        )
        return
    raise AssertionError(f"{label}: expected PacketPackageError matching {pattern!r}")


def _guard_block(*, packet_len: int = 40, branch_target: str = "__holdfast_packet_entry_refused") -> str:
    return f"""__holdfast_packet_checked_entry:
cgettag t0, c10
beqz t0, {branch_target}
cgetsealed t0, c10
bnez t0, {branch_target}
cgetbase t1, c10
cgetaddr t0, c10
bne t0, t1, {branch_target}
andi t0, t1, 7
bnez t0, {branch_target}
cgetlen t0, c10
li t2, 136
bne t0, t2, {branch_target}
cgetperm t0, c10
li t2, 6
bne t0, t2, {branch_target}
addi t3, t1, 136
cgettag t0, c11
beqz t0, {branch_target}
cgetsealed t0, c11
bnez t0, {branch_target}
cgetbase t1, c11
cgetaddr t0, c11
bne t0, t1, {branch_target}
andi t0, t1, 7
bnez t0, {branch_target}
cgetlen t0, c11
li t2, 56
bne t0, t2, {branch_target}
cgetperm t0, c11
li t2, 6
bne t0, t2, {branch_target}
bltu t1, t3, {branch_target}
addi t3, t1, 56
cgettag t0, c12
beqz t0, {branch_target}
cgetsealed t0, c12
bnez t0, {branch_target}
cgetbase t1, c12
cgetaddr t0, c12
bne t0, t1, {branch_target}
andi t0, t1, 7
bnez t0, {branch_target}
cgetlen t0, c12
li t2, 40
bne t0, t2, {branch_target}
cgetperm t0, c12
li t2, 6
bne t0, t2, {branch_target}
bltu t1, t3, {branch_target}
addi t3, t1, 40
cgettag t0, c13
beqz t0, {branch_target}
cgetsealed t0, c13
bnez t0, {branch_target}
cgetbase t1, c13
cgetaddr t0, c13
bne t0, t1, {branch_target}
andi t0, t1, 7
bnez t0, {branch_target}
cgetlen t0, c13
li t2, {packet_len}
__holdfast_packet_descriptor_bound_check:
bne t0, t2, {branch_target}
cgetperm t0, c13
li t2, 2
bne t0, t2, {branch_target}
bltu t1, t3, {branch_target}
addi t3, t1, {packet_len}
j __holdfast_packet_raw_entry
__holdfast_packet_entry_refused:
li a0, 1
ret
"""


_SAVE = """cmove c30, c2
cincoffsetimm c2, c2, -32
sc c30, 0(c2)
sc c1, 8(c2)"""
_RESTORE = """lc c1, 8(c2)
lc c2, 0(c2)
cjalr cnull, cra, 0"""
_COMPONENT_S = f"""# source-profile: verifiedos-scalar-source-v1; no pointer round-trip integer types
.text
helper:
{_SAVE}
{_RESTORE}

.text
.globl PrepareAndValidatePacket
PrepareAndValidatePacket:
{_SAVE}
.Lretry:
\tbeq a0, zero, .Ldone
\tcjal cra, helper
\tbne a0, zero, .Lretry
\tj .Ldone
.Lcold:
\tsc c10, 16(c2)
.Ldone:
{_RESTORE}

.text
.globl __holdfast_packet_raw_entry
__holdfast_packet_raw_entry:
{_SAVE}
\tcmove c10, c10
\tcmove c11, c11
\tcmove c12, c12
\tcmove c13, c13
\tcjal cra, PrepareAndValidatePacket
{_RESTORE}
"""


def _write_protected_dir(base_dir: Path, *, packet_len: int = 40, extra_data: str = "") -> Path:
    (base_dir / "compiler").mkdir(parents=True, exist_ok=True)
    comp_c = b"/* synthetic packet component */\n"
    pre_i = b"/* preprocessed */\n"
    comp_s_text = _COMPONENT_S + extra_data
    comp_s = comp_s_text.encode("utf-8")
    (base_dir / "packet_component.c").write_bytes(comp_c)
    (base_dir / "compiler" / "packet_component.i").write_bytes(pre_i)
    (base_dir / "compiler" / "packet_component.s").write_bytes(comp_s)

    short_s = ".text\n# test fixture\n" + _guard_block(packet_len=packet_len) + comp_s_text
    (base_dir / "short.s").write_text(short_s, encoding="utf-8")

    report = {
        "producer_revision": REVISION,
        "component_sha256": hashlib.sha256(comp_c).hexdigest(),
        "preprocessed_sha256": hashlib.sha256(pre_i).hexdigest(),
        "component_assembly_sha256": hashlib.sha256(comp_s).hexdigest(),
        "cases": {
            "overlap": {"guard_memory_events": 0, "outcome": "FramingShort"},
            "short": {"guard_memory_events": 0, "outcome": "FramingShort"},
            "truncated": {"guard_memory_events": 0, "refusal_pc": 2147484420},
        },
    }
    (base_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return base_dir


def _dummy_package_inputs() -> dict[str, Any]:
    h = hashlib.sha256(b"fixture").hexdigest()
    obj = {"sha256": h, "bytes": 16}
    return {
        "context": {
            "target": h,
            "specification": h,
            "model": h,
            "profile": h,
            "decoder": h,
            "dictionary": h,
        },
        "call_layout_bytes": CALL_LAYOUT_PATH.read_bytes(),
        "source_closure_bytes": b"source-closure",
        "contract_bytes": b"packet-contract",
        "proofs": {
            "derivation_template": obj,
            "correspondence": obj,
            "hyperproperties": [],
        },
    }


def _refuses_malformed_report() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        protected = _write_protected_dir(Path(tmp))
        report = json.loads((protected / "report.json").read_bytes())

        def extract() -> None:
            composition_packet.extract_protected_stream(protected, report_bytes=json.dumps(report).encode())

        for events in (0.0, False, 1):
            report["cases"]["short"]["guard_memory_events"] = events
            _expect_packet_error("guard_memory_events must be integer 0", extract, repr(events))
        report["cases"]["short"]["guard_memory_events"] = 0
        report["producer_revision"] = "z" * 40
        _expect_packet_error("invalid producer_revision", extract, "nonhex revision")


def _standalone_assembly_first_class_placement_and_export() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp))
        stream, report = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        assembled = composition_packet.assemble_standalone(
            stream,
            base=0x80000000,
            check_placements=(0x80100000, 0x80400000),
            configuration_path=CONFIG_PATH,
        )
        receipt = composition_packet.export_fixed_package(
            assembled,
            report=report,
            **_dummy_package_inputs(),
        )
        ensure(receipt["schema"] == composition_packet.SCHEMA, "receipt schema mismatch")
        ensure(receipt["raw_entry_excluded_from_exports"] is True, "raw entry must be excluded")
        ensure(receipt["production_admission"] is False, "production_admission must remain False")
        ensure(receipt["fixed_package"]["entry"] == 0, "entry offset must be 0")
        ensure(
            receipt["fixed_package"]["context"]["descriptor"] == hashlib.sha256(CALL_LAYOUT_PATH.read_bytes()).hexdigest(),
            "descriptor context must bind the exact call layout bytes",
        )
        ensure(
            receipt["fixed_package"]["exports"] == [{"name": composition_packet.EXPORT_NAME, "offset": 0}],
            "exports must only expose checked entry",
        )


def _refuses_call_layout_drift() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp))
        stream, report = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        assembled = composition_packet.assemble_standalone(stream, configuration_path=CONFIG_PATH)
        inputs = _dummy_package_inputs()
        original = json.loads(inputs["call_layout_bytes"])
        mutations = (
            ("entry", "packet_checked_entry"),
            ("object_alignment", 4),
            ("arguments", original["arguments"][::-1]),
            ("arguments", [*original["arguments"][:-1], {**original["arguments"][-1], "rights": "read-write"}]),
            ("arguments", [*original["arguments"][:-1], {**original["arguments"][-1], "bytes": 32}]),
            ("descriptor_fields", {**original["descriptor_fields"], "write_permission": {"offset": 28, "bytes": 4}}),
            ("returned_view_descriptor_offset", 12),
        )
        for field, value in mutations:
            changed_inputs = inputs.copy()
            changed_inputs["call_layout_bytes"] = json.dumps({**original, field: value}).encode("utf-8")
            _expect_packet_error(
                f"{field} differs from the protected ABI",
                lambda bound=changed_inputs: composition_packet.export_fixed_package(assembled, report=report, **bound),
                field,
            )

        inputs["context"]["descriptor"] = hashlib.sha256(b"holdfast-packet-descriptor-40B").hexdigest()
        _expect_packet_error(
            "descriptor context differs from the call layout SHA-256",
            lambda: composition_packet.export_fixed_package(assembled, report=report, **inputs),
            "placeholder descriptor digest",
        )


def _refuses_raw_entry_export_or_raw_entrypoint() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp))
        stream, report = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        assembled = composition_packet.assemble_standalone(stream, configuration_path=CONFIG_PATH)
        inputs = _dummy_package_inputs()
        raw_off = assembled["offsets"][composition_packet.RAW_ENTRY_SYMBOL]

        _expect_packet_error(
            "forbidden internal/raw",
            lambda: composition_packet.export_fixed_package(
                assembled,
                report=report,
                exports=[{"name": "__holdfast_packet_raw_entry", "offset": raw_off}],
                **inputs,
            ),
            "raw-entry export",
        )
        _expect_packet_error(
            "fixed-package entry offset",
            lambda: composition_packet.export_fixed_package(
                assembled,
                report=report,
                entry_offset=raw_off,
                **inputs,
            ),
            "raw-entry entrypoint",
        )


def _refuses_mutated_guard_or_bad_branch_target() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp) / "len32", packet_len=32)
        stream, _ = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        _expect_packet_error(
            "guard instruction word mismatch",
            lambda: composition_packet.assemble_standalone(stream),
            "mutated guard descriptor length",
        )

        bad_stream = (".text\n" + _guard_block(branch_target="__holdfast_packet_raw_entry") + _COMPONENT_S).replace(
            "\t", " "
        )
        _expect_packet_error(
            "guard instruction word mismatch",
            lambda: composition_packet.assemble_standalone(bad_stream),
            "hijacked branch target",
        )


def _assemble_component(component: str, base: int = 0x80000000) -> dict[str, Any]:
    stream = (".text\n" + _guard_block() + component).replace("\t", " ")
    return composition_packet.assemble_standalone(stream, base=base, check_placements=(base + 0x100000,))


def _packet_transfer_boundaries() -> None:
    original = _assemble_component(_COMPONENT_S)
    translated = _assemble_component(_COMPONENT_S, 0x180000000)
    ensure(original["rx"] == translated["rx"], "translated packet changed local calls or signed branches")
    raw = composition_packet.RAW_ENTRY_SYMBOL
    body = composition_packet.BODY_ENTRY_SYMBOL
    for name in (raw, body):
        for delta in (-4, 2, original["rx_bytes"]):
            symbols = dict(original["symbols"])
            symbols[name] = (".text", original["base"] + delta)
            _expect_packet_error(
                "aligned instruction inside RX",
                lambda table=symbols: composition_packet.verify_guard_machine_code(
                    original["rx"], table, original["base"],
                ),
                f"{name} at {delta}",
            )
    # The guard jump itself is reassembled with the one-past-the-end label.
    truncated = _COMPONENT_S.partition(f"{raw}:")[0] + f"{raw}:\n"
    _expect_packet_error("aligned instruction inside RX", lambda: _assemble_component(truncated), "missing raw code")


def _refuses_cold_transfers() -> None:
    # The unconditional jump skips this word. Exercise machine words as well
    # as source mnemonics so assembly syntax cannot hide an escaping edge.
    cold = "sc c10, 16(c2)"
    for instruction, reason in (
        (f".word {dialect.encode('cjal', [0, 4096], 0)}", "external RX target"),
        (f".word {dialect.encode('bgeu', [11, 13, -2048], 0)}", "external RX target"),
        ("beq a0, zero, .Ldone + 2", "unaligned"),
        ("j .Lretry + 2", "unaligned"),
        ("bne a0, zero, __holdfast_packet_descriptor_bound_check", "leaves its routine"),
        ("j __holdfast_packet_entry_refused", "leaves its routine"),
        ("j __holdfast_packet_raw_entry", "leaves its routine"),
        ("j .Ldone + 4", "bypasses link restoration"),
        ("cjal cra, __holdfast_packet_checked_entry", "earlier routine"),
        ("cjal cra, helper + 4", "earlier routine"),
        ("cjal cra, __holdfast_packet_raw_entry", "earlier routine"),
        ("cjal c3, helper", "link through cra"),
        ("cjalr cnull, c13, 0", "canonical return"),
        ("cjalr cnull, cra, 4", "canonical return"),
        ("cjalr cra, c13, 0", "canonical return"),
        ("cmove cra, c13", "overwrite the stack or link"),
        ("addi sp, zero, 0", "overwrite the stack or link"),
        ("sc c10, 8(c2)", "outside the routine's local slots"),
        ("sd x10, 28(c2)", "outside the routine's local slots"),
    ):
        changed = _COMPONENT_S.replace(cold, instruction)
        _expect_packet_error(reason, lambda code=changed: _assemble_component(code, 0x180000000), instruction)


def _packet_frame_bounds() -> None:
    # The repeated call within the branch loop reuses the same helper frame.
    original = _assemble_component(_COMPONENT_S)
    ensure(original["stack_bound_bytes"] == 3 * 32, "wrapper, validator and helper must all be counted")
    cold = _COMPONENT_S.replace("helper:", f"deep:\n{_SAVE.replace('-32', '-160')}\n{_RESTORE}\nhelper:")
    ensure(_assemble_component(cold)["stack_bound_bytes"] == 96, "an uncalled routine cannot grow the peak")
    cold = cold.replace("sc c10, 16(c2)", "cjal cra, deep")
    for base in (0x80000000, 0x180000000):
        ensure(_assemble_component(cold, base)["stack_bound_bytes"] == 32 + 32 + 160,
               "an untaken call must contribute to the largest nested frame")
    original["stack_bound_bytes"] -= 16
    _expect_packet_error("assembly metadata differs",
                         lambda: composition_packet.export_fixed_package(original, report={}, **_dummy_package_inputs()),
                         "understated frame bound")


def _refuses_reentry_and_raw_bypass() -> None:
    for old, replacement, reason in (
        ("cjal cra, helper", "j __holdfast_packet_raw_entry + 16", "leaves its routine"),
        ("cjal cra, helper", "j __holdfast_packet_checked_entry", "leaves its routine"),
        ("cjal cra, helper", "cjal cra, PrepareAndValidatePacket", "earlier routine"),
        ("cjal cra, PrepareAndValidatePacket", "cjal cra, helper", "raw wrapper"),
        ("cmove c13, c13", "cmove c13, c12", "raw wrapper"),
        ("sc c1, 8(c2)", "sc c10, 8(c2)", "stack and link save"),
        ("lc c1, 8(c2)", "lc c1, 16(c2)", "canonical return"),
        ("cjalr cnull, cra, 0", "addi x10, x0, 0", "no fallthrough"),
    ):
        changed = _COMPONENT_S.replace(old, replacement)
        _expect_packet_error(reason, lambda code=changed: _assemble_component(code), replacement)


def _refuses_rebound_rx_on_export() -> None:
    assembled = _assemble_component(_COMPONENT_S)

    def export() -> None:
        composition_packet.export_fixed_package(assembled, report={}, **_dummy_package_inputs())

    raw = composition_packet.RAW_ENTRY_SYMBOL
    assembled["offsets"][raw] += 4
    _expect_packet_error("assembly metadata differs", export, "redirected raw offset")
    assembled["offsets"][raw] -= 4
    pc = assembled["symbols"][".Lcold"][1]
    offset = pc - assembled["base"]
    changed = bytearray(assembled["rx"])
    changed[offset:offset + 4] = dialect.encode("cjal", [0, assembled["symbols"][raw][1]], pc).to_bytes(4, "little")
    assembled.update(rx=bytes(changed), rx_sha256=hashlib.sha256(changed).hexdigest())
    _expect_packet_error("leaves its routine", export, "recomputed digest after adding an edge to raw")


def _refuses_data_section_out_of_first_class_or_premature_admission() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp), extra_data="\n.data\n.word 1\n")
        stream, _ = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        _expect_packet_error(
            r"must not emit \.data",
            lambda: composition_packet.assemble_standalone(stream),
            "non-empty .data section",
        )

    with tempfile.TemporaryDirectory() as tmp:
        pdir = _write_protected_dir(Path(tmp))
        stream, report = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        _expect_packet_error(
            "outside executable FirstClass",
            lambda: composition_packet.assemble_standalone(
                stream,
                base=0x80000000,
                check_placements=(0x100000000,),
                configuration_path=CONFIG_PATH,
            ),
            "out-of-FirstClass placement",
        )

        assembled = composition_packet.assemble_standalone(stream, configuration_path=CONFIG_PATH)
        _expect_packet_error(
            "production_admission",
            lambda: composition_packet.export_fixed_package(
                assembled,
                report=report,
                production_admission=True,
                **_dummy_package_inputs(),
            ),
            "premature production_admission",
        )


def _opcode_index_handles_partial_masks() -> None:
    add = dialect.TABLE["add"]
    partial = replace(add, mask=add.mask & ~0x04)
    rows_by_opcode = composition_packet._scalar_profile_rows_by_opcode
    rows_by_opcode.cache_clear()
    try:
        with patch.dict(dialect.TABLE, {"partial": partial}, clear=True):
            buckets = rows_by_opcode()
            matching_opcodes = {opcode for opcode, rows in enumerate(buckets) if rows}
            ensure(matching_opcodes == {0x33, 0x37}, f"incorrect opcode buckets: {matching_opcodes}")
            ensure(all(buckets[opcode] == (partial,) for opcode in matching_opcodes),
                   "each compatible opcode must retain the full row and its mask")
    finally:
        rows_by_opcode.cache_clear()


def _refuses_cold_branch_out_of_profile_word() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cold_stub = _COMPONENT_S + f"\n.L_cold:\n\t.word {composition_packet.SCALAR_COLD_BRANCH_WORD:#x}\n"
        (Path(tmp) / "compiler").mkdir(parents=True, exist_ok=True)
        comp_c = b"/* synthetic packet component */\n"
        pre_i = b"/* preprocessed */\n"
        comp_s = cold_stub.encode("utf-8")
        (Path(tmp) / "packet_component.c").write_bytes(comp_c)
        (Path(tmp) / "compiler" / "packet_component.i").write_bytes(pre_i)
        (Path(tmp) / "compiler" / "packet_component.s").write_bytes(comp_s)
        (Path(tmp) / "short.s").write_text(".text\n" + _guard_block() + cold_stub, encoding="utf-8")
        (Path(tmp) / "report.json").write_text(
            json.dumps({
                "producer_revision": REVISION,
                "component_sha256": hashlib.sha256(comp_c).hexdigest(),
                "preprocessed_sha256": hashlib.sha256(pre_i).hexdigest(),
                "component_assembly_sha256": hashlib.sha256(comp_s).hexdigest(),
                "cases": {
                    "overlap": {"guard_memory_events": 0, "outcome": "FramingShort"},
                    "short": {"guard_memory_events": 0, "outcome": "FramingShort"},
                    "truncated": {"guard_memory_events": 0, "refusal_pc": 2147484420},
                },
            })
            + "\n",
            encoding="utf-8",
        )
        stream, _ = composition_packet.extract_protected_stream(Path(tmp), expected_revision=REVISION)
        _expect_packet_error(
            r"out-of-profile instruction.*0x022180d7",
            lambda: composition_packet.assemble_standalone(stream, configuration_path=CONFIG_PATH),
            "cold branch vector instruction",
        )


def _compose_and_verify_real_package_roundtrip() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        scratch_root = Path(tmp).resolve()
        pdir = scratch_root / "protected"
        _write_protected_dir(pdir)
        stream, report = composition_packet.extract_protected_stream(pdir, expected_revision=REVISION)
        assembled = composition_packet.assemble_standalone(
            stream,
            base=0x80000000,
            check_placements=(0x80100000,),
            configuration_path=CONFIG_PATH,
        )
        deriv_bytes = b"derivation-template-blob"
        corr_bytes = b"correspondence-blob"
        deriv_sha = hashlib.sha256(deriv_bytes).hexdigest()
        corr_sha = hashlib.sha256(corr_bytes).hexdigest()
        inputs = _dummy_package_inputs()
        inputs["proofs"] = {
            "derivation_template": {"sha256": deriv_sha, "bytes": len(deriv_bytes)},
            "correspondence": {"sha256": corr_sha, "bytes": len(corr_bytes)},
            "hyperproperties": [],
        }
        receipt = composition_packet.compose_and_verify_fixed_package(
            scratch_root,
            assembled,
            report=report,
            configuration_path=CONFIG_PATH,
            compose_dir_rel="out/packet-pkg",
            proof_objects={deriv_sha: deriv_bytes, corr_sha: corr_bytes},
            **inputs,
        )
        composed = receipt["composed_image"]
        storage = composed["static_storage"]["loaded_bytes_by_memory_class"]
        ensure(storage["FirstClass"]["code"] == receipt["rx_bytes"], "FirstClass code bytes mismatch")
        ensure(storage["SecondClass"] == {"code": 0, "rodata": 0, "initializer": 0}, "SecondClass must be 0")
        ensure((scratch_root / composed["image"]["path"]).is_file(), "composed ELF missing")
        ensure(receipt["raw_entry_excluded_from_exports"] is True, "raw entry must remain excluded")
        ensure(receipt["production_admission"] is False, "production_admission must remain False")


def cases() -> list[Case]:
    return [
        Case("composition-packet-malformed-report-refused", _refuses_malformed_report),
        Case("composition-packet-standalone-export", _standalone_assembly_first_class_placement_and_export),
        Case("composition-packet-call-layout-drift-refused", _refuses_call_layout_drift),
        Case("composition-packet-raw-entry-refused", _refuses_raw_entry_export_or_raw_entrypoint),
        Case("composition-packet-mutated-guard-refused", _refuses_mutated_guard_or_bad_branch_target),
        Case("composition-packet-transfer-boundaries", _packet_transfer_boundaries),
        Case("composition-packet-cold-transfers-refused", _refuses_cold_transfers),
        Case("composition-packet-frame-bounds", _packet_frame_bounds),
        Case("composition-packet-reentry-and-raw-bypass-refused", _refuses_reentry_and_raw_bypass),
        Case("composition-packet-rebound-rx-on-export-refused", _refuses_rebound_rx_on_export),
        Case("composition-packet-data-placement-admission-refused", _refuses_data_section_out_of_first_class_or_premature_admission),
        Case("composition-packet-partial-opcode-mask", _opcode_index_handles_partial_masks),
        Case("composition-packet-cold-branch-scalar-profile-refused", _refuses_cold_branch_out_of_profile_word),
        Case("composition-packet-compose-cas-elf-roundtrip", _compose_and_verify_real_package_roundtrip),
    ]
