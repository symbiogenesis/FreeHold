# SPDX-License-Identifier: Apache-2.0
"""Joined wire chronology and checked production-manifest consumption."""

import io
import json
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Self, override
from unittest.mock import call, patch

from tests import compiler_fixture
from tests.harness import TOOLS, Case, ensure
from vos import boot, dialect, scalar_client, scalar_join, supervisor, supervisor_context


def wire_publication_order() -> None:
    def read(lines: list[str]) -> scalar_join.WireTrace:
        return scalar_join.wire_trace(lines, request=0x1000, acknowledgment=0x2000,
                                      request_words=2, acknowledgment_words=2,
                                      supervisor_entry=0x8000, supervisor_top=0x9000)

    ensure(read([]) == scalar_join.WireTrace((), (), ()), "empty trace created a lifecycle event")
    request = ["I 1 0000000000008000 00000013\n", "W 1008 8 0 2\n", "W 1000 8 0 1\n"]
    early = [*request, "W 2008 1 0 5\n", "W 2000 8 0 1\n", "R 2000 8 0 1\n"]
    parsed = read(early)
    ensure(parsed.requests[0].words == (1, 2), "request cells lost their publication order")
    ensure(parsed.acknowledgments[0].words == (1, 5), "ack byte writes were not reconstructed")
    ensure(not parsed.later_reads, "same-reaction read passed as later acknowledgment consumption")
    later = read([*early, "I 2 0000000000008000 00000013\n", "R 2000 8 0 1\n",
                  "W 2000 8 0 1\n"])
    ensure(later.later_reads == (1,) and len(later.acknowledgments) == 1,
           "refreshing an acknowledgment invented a second effect result")
    kernel_read = read([*early, "I 2 0000000000008000 00000013\n",
                        "I 3 000000000000A000 00000013\n", "R 2000 8 0 1\n"])
    ensure(not kernel_read.later_reads, "a kernel read passed as supervisor acknowledgment consumption")


def retirement_acknowledgment_observer() -> None:
    layout = supervisor_context.layout(TOOLS.parent)

    def read(status: int, phase: int, *, sequence: int = 2, epoch: int = 2,
             started: int = 0) -> scalar_join.WireTrace:
        def stores(address: int, words: tuple[int, ...]) -> list[str]:
            return [f"W {address + index * 8:X} 8 0 {words[index]:X}"
                    for index in (*range(1, len(words)), 0)]

        request = stores(0x1000, (2, 1, 1, 7, 0, 0))
        ack = stores(0x2000, (sequence, status, 1, epoch, phase, 7, started, 0, 3, 1, 819, 900))
        return scalar_join.wire_trace(
            ["I 17 0000000000008000 00000013", *request,
             "I 29 000000000000A000 00000013", *ack,
             "I 32 000000000000A004 00000013", f"W 2000 8 0 {sequence:X}"],
            request=0x1000, acknowledgment=0x2000,
            request_words=layout["REQ_WORDS"], acknowledgment_words=layout["ACK_WORDS"],
            supervisor_entry=0x8000, supervisor_top=0x9000)

    complete = read(0, 1)
    incomplete = read(3, 3)
    transition = [(20, "before", 16), (22, "publish", 23), (24, "readback", 23)]
    observed = scalar_join.retirement_acknowledgments(complete, transition, 7, layout)
    ensure(observed == [{
        "sequence": 2, "members": 7, "request_epoch": 1, "reported_epoch": 2,
        "request_trace_order": 17, "bitmap_before_trace_order": 20, "previous_bitmap_word": 16,
        "bitmap_trace_order": 22, "published_bitmap_word": 23, "added_bitmap_mask": 7,
        "bitmap_readback_trace_order": 24, "observed_bitmap_word": 23,
        "ack_trace_order": 29, "ack_clock_sample": 819, "status": "OK",
    }], "retirement inputs were lost or a repeated acknowledgment created a second event")
    refused = scalar_join.retirement_acknowledgments(incomplete, transition, 7, layout)
    ensure(refused == [{**observed[0], "status": "INCOMPLETE"}],
           "advancing the epoch after bitmap readback hid an incomplete retirement")
    invalid = scalar_join.retirement_acknowledgments(read(1, 3, epoch=1), [], 7, layout)
    ensure(invalid[0]["status"] == "INVALID" and invalid[0]["observed_bitmap_word"] is None,
           "early refusal invented a bitmap publication")

    controls = [
        (scalar_join.WireTrace(complete.requests, (), ()), transition, "missing"),
        (read(0, 1, sequence=3), transition, "invalid"),
        (read(0, 1, epoch=1), transition, "incomplete"),
        (read(0, 3), transition, "incomplete"),
        (read(0, 1, started=1), transition, "incomplete"),
        (complete, [], "incomplete"),
        (complete, transition[1:], "ordered"),
        (complete, transition[:-1], "ordered"),
        (complete, [*transition[:-1], (24, "readback", 22)], "readback"),
        (complete, [*transition[:-1], (21, "readback", 23)], "readback"),
        (complete, [*transition, (25, "readback", 23)], "ordered"),
        (complete, [transition[0], (21, "publish", 23), *transition[1:]], "ordered"),
        (complete, [*transition, (30, "publish", 23)], "unpaired"),
        (complete, [*transition, (30, "readback", 23)], "unpaired"),
        (complete, [(20, "before", 17), *transition[1:]], "old grant bits"),
        (complete, [transition[0], (22, "publish", 7), (24, "readback", 7)], "old grant bits"),
        (complete, [transition[0], (22, "publish", 31), (24, "readback", 31)], "old grant bits"),
    ]
    for wire, effects, expected in controls:
        try:
            scalar_join.retirement_acknowledgments(wire, effects, 7, layout)
        except ValueError as error:
            ensure(expected in str(error), f"unexpected retirement refusal: {error}")
        else:
            raise AssertionError(f"retirement observation accepted {expected} evidence")


def fixed_table() -> None:
    ensure(scalar_join.table_rows(100, 20, 40, 4) == [
        ("copy", 120, 160), ("supervisor", 180, 200180),
        ("copy", 200200, 200240), ("supervisor", 200260, 400260)],
        "fixed rows changed width, role or common boundary charge")


def manifest_trace_bytes() -> None:
    expected = b"\x01\x00\x00\x00\x02\x03\x00\x00"
    symbols, _ = observer_symbols()
    symbols["supervisor_manifest"] = 0x100
    entry = symbols["supervisor_entry"]
    observed = scalar_join.lifecycle_target.ManifestTrace(symbols, expected)
    observed.write(0x100, 4, 0, 1)
    observed.write(0x104, 2, 0, 0x302)
    observed.instruction(entry, 0x13)
    ensure(not observed.facts(require_reads=False)["exact_generated_manifest_in_target"],
           "unobserved zero initialization counted as exact target bytes")
    observed.write(0x106, 2, 0, 0)
    observed.instruction(entry, 0x13)
    ensure(not all(observed.facts(require_reads=False).values()),
           "later repair hid wrong bytes at the first supervisor entry")
    complete = scalar_join.lifecycle_target.ManifestTrace(symbols, expected)
    complete.write(0xFE, 8, 0, int.from_bytes(b"xx" + expected[:6], "little"))
    complete.write(0x106, 2, 0, 0)
    complete.instruction(entry, 0x13)
    complete.instruction(entry + 4, dialect.encode("lhu", [5, 4, 10], entry + 4))
    complete.read(0x104, 2, 0, 0x302)
    ensure(all(complete.facts(require_reads=True).values()), "exact writes and load were refused")
    complete.write(0x108, 1, 0, 0)
    ensure(not complete.facts(require_reads=True)["manifest_unchanged_after_entry"],
           "post-entry write to manifest slot padding escaped the manifest account")
    tagged = scalar_join.lifecycle_target.ManifestTrace(symbols, expected)
    tagged.write(0x100, 8, 1, int.from_bytes(expected, "little"))
    tagged.instruction(entry, 0x13)
    ensure(not tagged.facts(require_reads=False)["exact_generated_manifest_in_target"],
           "tagged manifest data passed the scalar-layout account")


def observer_symbols() -> tuple[dict[str, int], list[tuple[int, int]]]:
    symbols = {name: 0x30000 + index * 0x1000 for index, name in enumerate((
        "supervisor_stack", "supervisor_manifest", "acknowledgment", "request",
        "saved_clear", "restore_context", "lifecycle_timer_entry",
        "lifecycle_trap_save_begin", "lifecycle_trap_save_end", "lifecycle_trap_scrub_end",
        "scalar_join_copy_entry", "scalar_join_copy_idle", "vos_restore_dispatch",
        "scalar_join_restore_image_dispatch", "k_vos_kernel_lifecycle_prepare",
        "scalar_join_clear_begin", "scalar_join_clear_word", "scalar_join_clear_end",
        "k_vos_kernel_lifecycle_retire_finish",
        "scalar_join_copy_base", "lifecycle_old_root_tag", "lifecycle_fresh_root_tag",
        "lifecycle_padding_sample", "scalar_join_padding_sample", "kernel_private",
        "service_state", "lifecycle_owned_span", "lifecycle_ack_publish", "lifecycle_bitmap_readback",
        "lifecycle_bitmap_before_publish", "lifecycle_bitmap_publish", "supervisor_publish", "scalar_join_copy_code",
        "vos_copy_partition_fault", "vos_restore_begin", "vos_restore_end", "supervisor_poll_return",
        "k_vos_kernel_lifecycle_fault", "seed_owned"))}
    symbols.update(supervisor_text_base=0x10000, supervisor_entry=0x10000,
                   supervisor_text_end=0x20000, supervisor_permission_control=0x10100)
    checks: list[tuple[int, int]] = []
    for reg, name, extent, perm in ((20, "supervisor_text_base", 65536, 0x1CB),
            (2, "supervisor_stack", scalar_join.lifecycle_target.STACK, 0xFE),
            (10, "supervisor_manifest", 512, 3), (11, "acknowledgment", 256, 3),
            (12, "request", 512, 7)):
        for suffix, expected in (("tag", 1), ("base", symbols[name]),
                                 ("length", extent), ("permissions", perm)):
            label = f"supervisor_cap_{reg}_{suffix}"
            symbols[label] = 0x11000 + len(checks) * 4
            checks.append((symbols[label], expected))
    return symbols, checks


def retirement_readback_trace() -> None:
    """Read the named store and load from independent serialized memory effects."""
    symbols, _ = observer_symbols()

    def prefix(order: int, pc: int) -> str:
        return f"I {order} {pc:016X} 00000013\n"

    def publish(cell: str, words: tuple[int, ...]) -> list[str]:
        return [f"W {symbols[cell] + 8 * index:X} 8 0 {words[index]:X}\n"
                for index in (*range(1, len(words)), 0)]

    before, readback = symbols["lifecycle_bitmap_before_publish"], symbols["lifecycle_bitmap_readback"]
    for effect_pc, before_effect, read_pc, effect, unexpected_store, expected in (
        (before, "R B000 8 0 0\n", readback, "R B000 8 0 7\n", "", True),
        (before + 4, "R B000 8 0 0\n", readback, "R B000 8 0 7\n", "", False),
        (before, "R B008 8 0 0\n", readback, "R B000 8 0 7\n", "", False),
        (before, "R B000 8 0 8\n", readback, "R B000 8 0 7\n", "", False),
        (before, "R B000 8 0 0\n", readback + 4, "R B000 8 0 7\n", "", False),
        (before, "R B000 8 0 0\n", readback, "R B000 8 1 7\n", "", False),
        (before, "R B000 8 0 0\n", readback, "R B000 4 0 7\n", "", False),
        (before, "R B000 8 0 0\n", readback, "R B000 8 0 7\n", "W B001 1 0 0\n", False),
    ):
        lines = [prefix(1, symbols["supervisor_publish"]), *publish("request", (2, 1, 1, 7)),
                 prefix(2, effect_pc), before_effect,
                 prefix(3, symbols["lifecycle_bitmap_publish"]), "W B000 8 0 7\n", unexpected_store,
                 prefix(4, read_pc), effect, prefix(5, symbols["lifecycle_ack_publish"]),
                 *publish("acknowledgment", (2, 0, 1, 2, 1, 7, 0))]
        with tempfile.TemporaryDirectory(prefix="vos-retirement-readback-") as temporary:
            log = Path(temporary) / "trace"
            log.write_text("".join(lines), encoding="utf-8")
            result = scalar_join.observations(log, symbols, (0xA000, 0xA008), (0xB000, 1),
                                              {"root": str(TOOLS.parent)}, "none")
        facts = result["facts"]
        ensure(isinstance(facts, dict) and facts["retirement_publication_and_ack_linked"] is expected,
               f"wrong bitmap linkage verdict: {effect_pc:x} {before_effect!r} {read_pc:x} {effect!r} {unexpected_store!r}")


def copy_reset_observer() -> None:
    with patch.object(scalar_join.copy_partition, "OWNED_BYTES", 32):
        _copy_reset_observer()


def _copy_reset_observer() -> None:
    symbols, _ = observer_symbols()
    base = symbols["lifecycle_owned_span"]
    count = scalar_join.copy_partition.OWNED_BYTES // 8
    end_order = 6 + count

    def instruction(order: int, name: str) -> str:
        return f"I {order} {symbols[name]:016X} 00000013\n"

    def publish(name: str, words: tuple[int, ...]) -> list[str]:
        return [f"W {symbols[name] + 8 * index:X} 8 0 {words[index]:X}\n"
                for index in (*range(1, len(words)), 0)]

    def observed(directory: Path, *, change: str = "", status: int = 0) -> dict[str, object]:
        lines = [instruction(1, "supervisor_publish"), *publish("request", (2, 1, 1, 7)),
                 instruction(2, "lifecycle_bitmap_before_publish"), "R B000 8 0 0\n",
                 instruction(3, "lifecycle_bitmap_publish"), "W B000 8 0 7\n",
                 instruction(4, "lifecycle_bitmap_readback"), "R B000 8 0 7\n",
                 instruction(5, "scalar_join_clear_begin")]
        for index in range(count):
            pc = "seed_owned" if change == "instruction" and index == 1 else "scalar_join_clear_word"
            order = 6 + index - int(change == "same-order" and index == 1)
            address = base + 8 * index - 8 * int(change == "repeat" and index == 1)
            lines.append(instruction(order, pc))
            if change != "omitted" or index != count - 1:
                tag = int(change == "tagged" and index == 1)
                lines.append(f"W {address:X} 8 {tag} 0\n")
        if change != "open":
            lines.append(instruction(end_order, "scalar_join_clear_end"))
        finish_order = end_order if change == "finish-order" else end_order + 1
        lines += [instruction(finish_order, "k_vos_kernel_lifecycle_retire_finish"),
                  instruction(end_order + 2, "lifecycle_ack_publish"),
                  *publish("acknowledgment", (2, status, 1, 2, 1, 7, 0))]
        path = directory / "trace"
        path.write_text("".join(lines), encoding="utf-8")
        return scalar_join.observations(path, symbols, (0xA000, 0xA008), (0xB000, 1),
                                        {"root": str(TOOLS.parent)}, "incomplete" if status else "none")

    with tempfile.TemporaryDirectory(prefix="vos-copy-reset-") as temporary:
        directory = Path(temporary)
        expected = {"retirement_sequence": 2, "span_base": base, "cleared_bytes": count * 8,
                    "begin_trace_order": 5, "end_trace_order": end_order, "finish_trace_order": end_order + 1}
        for status in (0, 3):
            result = observed(directory, status=status)
            ensure(result["copy_reset"] == expected, f"copy reset observation changed with status {status}")
        for change in ("instruction", "same-order", "repeat", "omitted", "tagged", "open", "finish-order"):
            ensure(observed(directory, change=change)["copy_reset"] is None,
                   f"copy reset credited after {change} mutation")


def manifest_permission_observer() -> None:
    """Independent serialized traces must satisfy the joined control's oracle."""
    symbols, checks = observer_symbols()
    manifest = b"\x03\x00\x00\x00\x01\x00\x00\x00"

    def observed(payload: bytes, *, successful_write: bool = False,
                 fault_pc: int = 0x10100) -> dict[str, object]:
        lines = ["I 1 0000000000009000 00000013\n",
                 f"W {symbols['supervisor_manifest']:X} 8 0 {int.from_bytes(payload, 'little'):X}\n",
                 "I 2 0000000000010000 00000013\n"]
        for index, (pc, expected) in enumerate(checks, 3):
            lines += [f"I {index} {pc:016X} 00000013\n", f"X 5 0 {expected:016X}\n"]
        lines.append(f"I 30 {fault_pc:016X} 00003023\n")
        if successful_write:
            lines.append(f"W {symbols['supervisor_manifest']:X} 8 0 3\n")
        lines.append("T 0 28\n")
        with tempfile.TemporaryDirectory(prefix="vos-manifest-observer-") as temporary:
            log = Path(temporary) / "trace"
            log.write_text("".join(lines), encoding="utf-8")
            return scalar_join.observations(log, symbols, (0xA000, 0xA008), (0xB000, 1),
                                            {"root": str(TOOLS.parent)}, "manifest-write", manifest)

    ensure(observed(manifest)["ok"] is True, "exact readonly manifest fault trace was refused")
    ensure(observed(b"\x04" + manifest[1:])["ok"] is False,
           "wrong initialized bytes passed the joined manifest oracle")
    ensure(observed(manifest, successful_write=True)["ok"] is False,
           "successful supervisor manifest store passed the named fault control")
    ensure(observed(manifest, fault_pc=0x10104)["ok"] is False,
           "fault at another instruction passed as the attempted manifest store")


def manifest_consumer_observations() -> None:
    symbols, _ = observer_symbols()
    address = symbols["supervisor_manifest"]
    manifest = b"\x03\x00\x00\x00\x01\x00\x00\x00"

    def instruction(order: int, pc: int, word: int = 0x13) -> str:
        return f"I {order} {pc:016X} {word:08X}\n"

    entry = symbols["supervisor_entry"]
    load_word = dialect.encode("lwu", [5, 4, 10], entry + 4)
    expected_load = f"R {address + 4:X} 4 0 1\n"
    prefix = [instruction(1, 0x9000), f"W {address:X} 8 0 {int.from_bytes(manifest, 'little'):X}\n",
              instruction(2, entry), instruction(3, entry + 4, load_word), expected_load]
    supervisor_load = instruction(6, entry + 4, load_word)
    for name, effects, stores, reads_match, unchanged in (
        ("matching scalar load", [supervisor_load, expected_load], [], True, True),
        ("missing load", [supervisor_load], [], False, True),
        ("kernel load", [instruction(6, 0x9000, load_word), expected_load], [], False, True),
        ("different scalar value", [supervisor_load, f"R {address + 4:X} 4 0 2\n"], [], False, True),
        ("tagged scalar value", [supervisor_load, f"R {address + 4:X} 4 1 1\n"], [], False, True),
        ("overlong load", [supervisor_load, f"R {address + 4:X} 8 0 1\n"], [], False, True),
        ("different width within layout", [supervisor_load, f"R {address + 4:X} 1 0 1\n"], [], False, True),
        ("non-load instruction", [instruction(6, entry + 4), expected_load], [], False, True),
        ("two effects from a scalar load", [supervisor_load, expected_load, expected_load], [], False, True),
        ("effect after trap", [supervisor_load, "T 1 7\n", expected_load], [], False, True),
        ("load without a new entry", [instruction(6, 0x9000), instruction(7, entry + 4, load_word), expected_load],
         [], False, True),
        ("write then restore", [supervisor_load, expected_load],
         [f"W {address + 4:X} 4 0 2\n", f"W {address + 4:X} 4 0 1\n"], True, False),
    ):
        with tempfile.TemporaryDirectory(prefix="vos-manifest-consumer-") as temporary:
            log = Path(temporary) / "trace"
            log.write_text("".join([*prefix, instruction(4, 0x9000), *stores,
                                    instruction(5, entry), *effects]), encoding="utf-8")
            bound: dict[str, object] = {"root": str(TOOLS.parent), "longest_path_steps": 1}
            scalar = scalar_join.observations(log, symbols, (0xA000, 0xA008), (0xB000, 1), bound, "stale", manifest)
            component = scalar_join.lifecycle_target.observations(
                log, symbols, (0xA000, 0xA008), (0xB000, 1), bound, "stale", manifest)
        for result in (scalar, component):
            facts = result["facts"]
            ensure(isinstance(facts, dict) and facts["exact_generated_manifest_in_target"] is True and
                   facts["actual_supervisor_manifest_reads"] is reads_match and
                   facts["manifest_unchanged_after_entry"] is unchanged,
                   f"wrong manifest consumption verdict for {name}")


def generated_pipeline(generated: bool = True, drift: str = "", *,
                       installed: bool = False, focused: bool = False) -> None:
    """Exercise real joined source generation, with synthetic target execution."""
    with tempfile.TemporaryDirectory(prefix="vos-scalar-manifest-") as temporary:
        fixture = Path(temporary)
        root = TOOLS.parent
        ccomp = compiler_fixture.create(fixture)
        out = fixture / "joined"
        simulator, receipt = fixture / "simulator", fixture / "model.json"
        simulator.write_bytes(b"synthetic executor")
        receipt.write_text("{}", encoding="utf-8")
        snapshot = supervisor.checked_manifest(root)
        expected = scalar_join.lifecycle_target.manifest_bytes(json.loads(snapshot["manifest.json"])["payload"])
        compiled_roles: list[str] = []
        emitted: list[str] = []
        executed: list[str] = []

        def compile_c(args: list[str], unit: Path, work: Path, _timeout: int) -> SimpleNamespace:
            role = work.name
            compiled_roles.append(role)
            if role == "kernel":
                ensure(("-DVOS_JOIN_IMAGE_MANIFEST" in args) == installed,
                       "kernel used the wrong manifest source")
                ensure("-DVOS_JOIN_INITIAL_EPOCH=1" in args and
                       f"-DVOS_JOIN_OWNED_BYTES={scalar_join.copy_partition.OWNED_BYTES}" in args,
                       "generated mode changed the joined epoch or complete copy allocation")
                ensure(unit == (out / "manifest-target.c" if generated else
                                root / "components/supervisor/test/context_join.c"),
                       "scalar kernel compiled the wrong manifest producer")
                if generated:
                    ensure((out / "manifest.c").read_bytes() == snapshot["manifest.c"],
                           "joined compiler did not consume the immutable projection")
                    ensure('#include "manifest.c"' in unit.read_text(encoding="utf-8"),
                           "joined unit omitted the actual generated object")
                    if drift in {"manifest.c", "manifest.json", "compile-unit"}:
                        changed = unit if drift == "compile-unit" else out / drift
                        changed.write_bytes(changed.read_bytes() + b" ")
            elif role == "supervisor":
                ensure(unit == root / "components/supervisor/test/context_join.c",
                       "reactor compiled a replacement implementation")
            elif role == "client":
                ensure(installed and unit == root / "components/supervisor/test/recovery_client.c",
                       "wrong client producer")
            else:
                ensure(unit == root / "components/copy-service/test/target_unit.c",
                       "joined source omitted the real copy producer")
            return SimpleNamespace(stream=f"{role}_body:\n    ret\n", diagnostics="")

        def assemble(text: str, *_args: object, **_kwargs: object) -> SimpleNamespace:
            init = "call k_vos_join_bind" if installed else "call k_vos_join_init"
            ensure(all(label in text for label in
                       ("k_kernel_body:", "s_supervisor_body:", "copy_body:",
                        "scalar_join_copy_entry:", init, "call s_vos_join_react")),
                   "joined source generation dropped an actual component")
            emitted.append(text)
            return SimpleNamespace(symbols={"grant_slots": 512, "scalar_join_copy_code": 0,
                                             "scalar_join_copy_code_end": 16},
                                   assemble=lambda *, record_sites=False: ([], {}, 0))

        def execute(case: scalar_join.TargetCase) -> dict[str, object]:
            ensure(case.expected_manifest == (expected if generated else None),
                   "joined observer did not receive the independent manifest layout")
            ensure((case.manifest_binding is not None) == installed, "joined image lost its policy binding")
            if case.manifest_binding is not None:
                ensure(case.manifest_binding["image_sha256"] == scalar_join.receipts.digest(out / f"{case.name}.elf")
                       and case.symbols["supervisor_manifest"] == scalar_join.lifecycle_target.IMAGE_MANIFEST_BASE,
                       "launch binding did not use the prepared ELF and reservation")
            executed.append(case.name)
            if drift == "execute-unit":
                unit = out / "manifest-target.c"
                unit.write_bytes(unit.read_bytes() + b" ")
            return {"ok": True}

        def reaction(_counts: dict[str, int], *, backoff_count: int) -> dict[str, object]:
            ensure(backoff_count == (4 if generated else 1),
                   "joined reaction account omitted admitted backoff entries")
            return {"backoff_count": backoff_count}

        with ExitStack() as stack:
            replacements = [
                (scalar_join.compiler_provenance, "find_root", lambda: fixture),
                (scalar_join.receipts, "inputs", lambda *args: {}),
                (scalar_join, "compiler_inputs", lambda *args: {}),
                (scalar_join.cd, "compile_c", compile_c),
                (scalar_join.lifecycle_target, "instruction_counts", lambda *args: {}),
                (scalar_join.lifecycle_target, "longest_path", lambda *args: {"longest_path_steps": 1}),
                (scalar_join.lifecycle_target, "reaction_path", reaction),
                (scalar_join.asm, "Assembler", assemble),
                (scalar_join.kernel_target, "revocation_window", lambda *args: (512, 1)),
                (scalar_join.image, "write_elf", lambda path, *args: path.write_bytes(b"synthetic image")),
                (scalar_join, "ProcessPoolExecutor", ThreadPoolExecutor),
                (scalar_join, "execute_case", execute),
            ]
            for module, member, replacement in replacements:
                stack.enter_context(patch.object(module, member, replacement))
            complete = stack.enter_context(patch.object(scalar_join.model_build_receipt, "require_build"))
            probe = stack.enter_context(patch.object(scalar_join, "_focused", return_value={
                "full_model_acceptance": "pending", "bundled_model_tests": "not-run"}))
            report = scalar_join.run(root, out, ccomp, [], simulator, receipt,
                                     generated_manifest=generated and not installed,
                                     image_manifest=installed, focused_simulator_root=root if focused else None)
            ensure(complete.call_count == (0 if focused else 1) and probe.call_count == (2 if focused else 0),
                   "recovery probe bypassed the selected simulator validator")
        ensure(compiled_roles == ["kernel", "supervisor", "copy", *(["client"] if installed else [])],
               "joined compile membership changed")
        expected_controls = ["none", "stale", "incomplete", "manifest-write"] if generated else ["none", "stale", "incomplete"]
        if installed:
            expected_controls = (["none", "interrupted", "scheduled", "manifest-write"] if focused
                                 else [*expected_controls, "interrupted", "scheduled"])
            scheduled = emitted[expected_controls.index("scheduled") + 1]
            ensure("scalar_visit_clock:" in scheduled and "vos_copy_partition_live_wait:" in scheduled
                   and "vos_copy_partition_empty_wait:" in scheduled and "j vos_restore_setup" in scheduled
                   and "client_client_body:" in scheduled and "scalar_client_scrub:" in scheduled
                   and scheduled.count("call scalar_client_dispatch") == 3,
                   "scheduled case lacks queue waits or timer restoration")
            for stage in ("empty", "live"):
                poll = f"vos_copy_partition_{stage}_poll"
                ensure(f"    wfi\n{poll}:\n    lbu x6, 1(c7)\n    bne x6, x5, {poll}\n" in scheduled,
                       f"{stage} visit must poll the timer byte after an early wake")
        ensure(sorted(executed) == sorted(expected_controls), "joined controls omitted a required path")
        ensure(report["ok"] is True and report["production_admission"] is False and
               report["milestone_acceptance"] == "open", "fixture execution promoted acceptance")
        ensure(report["production_manifest"] == ({
            name: scalar_join.receipts.digest(out / name) for name in snapshot} if generated else {}),
            "joined receipt lost its checked projection identities")
        if generated:
            control = emitted[expected_controls.index("manifest-write") + 1]
            ensure("supervisor_permission_control:\n    sd x0, 0(c10)" in control and
                   "li x6, supervisor_permission_control" in control,
                   "joined manifest write control lacks the actual store and named fault check")
            ensure("    ld x5, 80(c11)\n    beqz x5, supervisor_poll_return" in emitted[0],
                   "short-delay generated policy lost its initial empty publication")


def generated_drift() -> None:
    for name in ("manifest.c", "manifest.json", "compile-unit", "execute-unit"):
        try:
            generated_pipeline(drift=name)
        except ValueError as error:
            ensure("changed during" in str(error), f"wrong joined snapshot refusal: {error}")
        else:
            raise AssertionError(f"joined target accepted snapshot drift: {name}")


def locked_producer_refusal() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-scalar-producer-refusal-") as temporary:
        root = Path(temporary)
        out = root / "out"
        with (patch.object(scalar_join.compiler_provenance, "read",
                           side_effect=ValueError("contained compiler toolchain does not bind the recorded lock")),
              patch.object(scalar_join.cd, "compile_c") as compile_c):
            try:
                scalar_join.run(root, out, root / "ccomp", [], root / "simulator",
                                root / "receipt", generated_manifest=True)
            except ValueError:
                pass
            else:
                raise AssertionError("generated scalar join bypassed locked compiler preflight")
            ensure(not compile_c.called, "unqualified compiler reached target compilation")
        report = json.loads((out / "report.json").read_bytes())
        ensure(report["status"] == "refused" and report["stage"] == "compiler-provenance" and
               report["target_execution"] is False and report["generated_manifest"] is True,
               "preflight refusal invented target execution or lost the selected mode")


def retained_compiler_selection() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        compiler = compiler_fixture.create(root)
        provenance = scalar_join.compiler_provenance
        retained = root / provenance.Q39_LOCK
        for focused, exact in ((False, True), (True, True), (True, False)):
            identity = scalar_join.receipts.digest(compiler) if exact else "0" * 64
            with (patch.object(provenance, "Q39_COMPILER_SHA256", identity),
                  patch.object(provenance, "q39_lock", return_value=retained) as select,
                  patch.object(provenance, "read", side_effect=ValueError("test refusal")) as read):
                try:
                    scalar_join.run(root, root / "out", compiler, [], root / "sim", root / "receipt",
                                    image_manifest=True, focused_simulator_root=root if focused else None)
                except ValueError as error:
                    ensure(str(error) == "test refusal", "wrong compiler refusal")
                else:
                    raise AssertionError("compiler refusal did not stop execution")
                if focused and exact:
                    select.assert_called_once_with(root)
                    read.assert_called_once_with(compiler, retained)
                else:
                    select.assert_not_called()
                    read.assert_called_once_with(compiler)


def retained_compiler_drift() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        compiler = compiler_fixture.create(root)
        provenance = scalar_join.compiler_provenance
        with (patch.object(provenance, "Q39_COMPILER_SHA256", scalar_join.receipts.digest(compiler)),
              patch.object(provenance, "q39_lock", return_value=root / provenance.Q39_LOCK),
              patch.object(provenance, "read", return_value=({"compiler_sha256": "0" * 64}, {}))):
            try:
                scalar_join.run(root, root / "out", compiler, [], root / "sim", root / "receipt",
                                image_manifest=True, focused_simulator_root=root)
            except ValueError as error:
                ensure(str(error) == "retained Q39 compiler changed during qualification", "wrong drift refusal")
            else:
                raise AssertionError("changed compiler survived focused qualification")
        report = json.loads((root / "out" / "report.json").read_bytes())
        ensure(report["status"] == "refused" and report["stage"] == "compiler-provenance"
               and report["target_execution"] is False, "compiler drift escaped the preflight")


def joined_boot_observer() -> None:
    """Exercise the real streaming boot observer and joined receipt on scripted processes."""
    for scenario in ("normal", "stale", "incomplete", "manifest-write", "unexpected-copy",
                     "missing-copy", "wrong-order", "console-mismatch", "htif-failure",
                     "process-failure", "timeout", "missing-exit", "lifecycle-failure",
                     "late-failure", "changed-source", "changed-image"):
        _joined_boot_case(scenario)


def _joined_boot_case(scenario: str) -> None:
    with tempfile.TemporaryDirectory(prefix="vos-scalar-boot-") as temporary:
        out = Path(temporary)
        name = "manifest-write" if scenario == "unexpected-copy" else (
            scenario if scenario in {"stale", "incomplete", "manifest-write"} else "none")
        (out / f"{name}.elf").write_bytes(b"scripted image")
        (out / f"{name}.s").write_bytes(b"scripted compiled-source placeholder")
        entries = [0x1000, 0x2000, 0x3000]
        if scenario in {"missing-copy", "manifest-write"}:
            entries.pop()
        if scenario == "wrong-order":
            entries[:2] = reversed(entries[:2])
        lines = [f"I {index} {pc:016X} 00000013\n" for index, pc in enumerate(entries)]
        lines += ["T 0 28\n", "W 0000000000004000 8 0 0101000000000041\n", "SUCCESS\n"]
        if scenario != "missing-exit":
            # The final commit record deliberately has no newline. Both the
            # boot projector and the lifecycle observer must see it.
            lines.append("W 0000000000004000 8 0 " +
                         ("0000000000000003" if scenario == "htif-failure" else "0000000000000001"))
        if scenario == "late-failure":
            lines[-1] += "\n"
            lines.append("FAILURE: 3 (0x3)")
        text = "".join(lines)
        killed: list[bool] = []

        class Stream(io.StringIO):
            @override
            def read(self, size: int | None = -1) -> str:
                raise AssertionError("boot observer must stream rather than read the trace whole")

            @override
            def readlines(self, hint: int = -1) -> list[str]:
                raise AssertionError("boot observer must stream rather than collect trace lines")

        class Process:
            def __init__(self, argv: list[str], **kwargs: object) -> None:
                ensure(kwargs["cwd"] == out, "joined simulator lost its assigned lane directory")
                Path(argv[argv.index("--terminal-log") + 1]).write_bytes(
                    b"B" if scenario == "console-mismatch" else b"A")
                self.stdout = Stream(text)

            def __enter__(self) -> Self:
                return self

            def __exit__(self, *_args: object) -> None:
                ensure(self.stdout.tell() == len(text), "boot observer omitted the final trace line")

            def wait(self) -> int:
                if scenario in ("changed-source", "changed-image"):
                    suffix = "s" if scenario == "changed-source" else "elf"
                    (out / f"{name}.{suffix}").write_bytes(b"substitution")
                return -9 if killed else (1 if scenario == "process-failure" else 0)

            def kill(self) -> None:
                killed.append(True)

        class Timer:
            def __init__(self, _interval: float, callback: Callable[[], None]) -> None:
                self.callback = callback

            def start(self) -> None:
                if scenario == "timeout":
                    self.callback()

            def cancel(self) -> None:
                pass

        case = scalar_join.TargetCase(out / "simulator", out / "profile", out, name,
            {"_start": 0x1000, "supervisor_entry": 0x2000,
             "scalar_join_copy_entry": 0x3000, "tohost": 0x4000},
            (0, 0), (0, 0), {"root": str(out)}, 100, 10)
        with (patch.object(boot.subprocess, "Popen", Process),
              patch.object(boot.threading, "Timer", Timer),
              patch.object(scalar_join.scalar_wiring, "verify", return_value=[{"pc": 0x1000}]) as wiring,
              patch.object(scalar_join, "_ScalarJoinObserver", autospec=True) as lifecycle):
            lifecycle.return_value.finish.return_value = {"ok": scenario != "lifecycle-failure"}
            if scenario in ("changed-source", "changed-image"):
                try:
                    scalar_join.execute_case(case)
                except ValueError as error:
                    ensure("source or image changed" in str(error), f"wrong refusal: {error}")
                    return
                raise AssertionError("retained grant sites for substituted bytes")
            result = scalar_join.execute_case(case)
        if name == "none":
            wiring.assert_called_once_with(out, "scripted compiled-source placeholder", b"scripted image", manifest=None)
            ensure(lifecycle.return_value.finish.return_value.get("static_grant_sites") == [{"pc": 0x1000}],
                   "normal receipt omitted scalar grant sites")
        else:
            wiring.assert_not_called()
        lifecycle.assert_called_once_with(case.symbols, case.windows, case.bitmap, case.bound,
                                          case.name, case.expected_manifest, None)
        ensure(lifecycle.return_value.method_calls == [*(call.feed(line) for line in lines), call.finish()],
               "lifecycle observer must see every line in order before finishing")
        ensure((out / f"{name}.trace").read_bytes() == text.encode("utf-8"),
               "retained trace differs from the streamed bytes")
        passed = scenario in {"normal", "stale", "incomplete", "manifest-write"}
        ensure(result["ok"] is passed, f"joined boot result changed for {scenario}: {result}")
        observed = result["boot_observation"]
        ensure(isinstance(observed, dict), "joined receipt omitted boot observations")
        if not isinstance(observed, dict):
            return
        ensure(observed["production_admission"] is False and observed["milestone_acceptance"] == "open",
               "scripted observer test promoted a bounded checkpoint to full boot acceptance")
        ensure(observed["event_sha256"] == scalar_join.receipts.digest(out / f"{name}.events") and
               observed["console_sha256"] == scalar_join.receipts.digest(out / f"{name}.console"),
               "joined receipt does not bind retained events and console bytes")
        ensure(observed["timed_out"] is (scenario == "timeout"), "timeout status was lost")
        if scenario == "lifecycle-failure":
            ensure(observed["findings"] == [], "lifecycle refusal was replaced by boot failure")


def interrupted_trace_controls() -> None:
    symbols = {"lifecycle_owned_span": 0x4000, "service_state": 0x2000, "scalar_join_copy_code": 0x10000,
               "scalar_join_copy_code_end": 0x20000, "vos_copy_submit": 0x10100,
               "vos_copy_submit_return": 0x10200, "vos_copy_take": 0x10300,
               "vos_copy_take_return": 0x10400, "vos_copy_notify_store": 0x10500}
    reader = scalar_join._Recovery(symbols, 0x1000)
    ring = bytearray(64)
    for generation, start, payload in ((1, 10, 123), (2, 30, 124)):
        reader.events.append((start, "entry", generation))
        for i, (offset, width, value) in enumerate(((0, 1, 0), (1, 1, 0), (8, 4, generation))):
            reader.write(start + i + 1, 0x10010, (0x4000 + offset, width, 0, value), ring)
        ring[4], ring[16], ring[24], ring[28], ring[32], ring[40] = 1, 2, 1, 7, 1, payload
        reader.write(start + 4, 0x10104, (0x4000, 1, 0, 1), ring)
        if generation == 2:
            reader.write(start + 5, 0x10500, (0x1000, 8, 0, 1), ring)
            reader.write(start + 6, 0x10600, (0x2048, 1, 0, payload), ring)
            ring[0] = 1
            reader.write(start + 7, 0x10304, (0x4001, 1, 0, 1), ring)
            reader.events.append((start + 8, "read-result", payload))
        reader.events.append((start + 9, "fault", 28))

    def publication(order: int, words: tuple[int, ...]) -> scalar_join.Publication:
        return scalar_join.Publication(order, 1, 0x400, words)

    wire = scalar_join.WireTrace(
        (publication(1, (1,)), publication(20, (2,)), publication(25, (3,))),
        (publication(2, (1, 0, 2, 1)), publication(22, (2, 0, 1, 2)), publication(28, (3, 0, 2, 2))), ())
    ensure(reader.valid(wire), f"valid recovery trace refused: {reader.events}")
    original = reader.events.copy()
    for index, (order, event, value) in enumerate(original):
        for mutation in ([], [(order, event, value + 1)], [(order, event, value)] * 2):
            reader.events = original[:index] + mutation + original[index + 1:]
            ensure(not reader.valid(wire), f"accepted changed {event}")
    reader.events = original
    for bad in (publication(31, (3, 0, 2, 2)), publication(28, (3, 0, 2, 1)), publication(28, (3, 2, 2, 2))):
        ensure(not reader.valid(replace(wire, acknowledgments=(*wire.acknowledgments[:-1], bad))),
               "accepted a late, stale or refused restart")


def scheduled_queue_visits() -> None:
    symbols = {"lifecycle_owned_span": 0x4000, "service_state": 0x2000, "vos_restore_dispatch": 0x0800,
               "vos_copy_partition_empty_wait": 0x1000, "vos_copy_partition_empty_resume": 0x1004,
               "vos_copy_partition_live_wait": 0x1100, "vos_copy_partition_live_resume": 0x1104,
               "scalar_visit_clock": 20, "scalar_visit_produced": 24, "scalar_visit_consumed": 28,
               "scalar_visit_armed": 32, "scalar_visit_generation": 36, "scalar_visit_deadline": 48}
    recovery = scalar_join._Recovery(symbols, 0x5000)
    recovery.events = [(1, "generation", 2), (25, "publish-request-7", 124), (45, "notify", 1)]

    def visits(*, changed_tag: bool = False, wrong_load: bool = False) -> scalar_join._TimedVisits:
        reader = scalar_join._TimedVisits(symbols, (0x6000, 0x7000))
        regs = {1: (1, 7)}
        for i in range(2):
            pc, start, deadline = 0x1000 + i * 256, i * 20 + 10, 100 * (1 + i)
            reader.instruction(start, pc, pc - 4, regs)
            reader.effect(start, "T", pc, (1, 7))
            reader.effect(start + 1, "R", 20, (0x7000, 8, 0, deadline + 20))
            reader.effect(start + 2, "R", 24, (0x4000, 1, 0, i))
            reader.effect(start + 3, "R", 28, (0x4001, 1, 0, 0))
            reader.effect(start + 4, "R", 32, (0x4004, 1 if wrong_load else 4, 0, 0))
            reader.effect(start + 5, "R", 36, (0x4008, 4, 0, 2))
            reader.effect(start + 6, "W", 48, (0x6000, 8, 0, deadline + 100))
            reader.instruction(start + 7, pc + 4, 0x0800, {1: (0, 7)} if changed_tag else regs)
        return reader

    reader = visits()
    ensure(reader.valid(recovery, 100, 100), f"ordered timer visits refused: {reader.events}")
    ensure(not visits(changed_tag=True).valid(recovery, 100, 100), "dropped tag survived a timer visit")
    ensure(not visits(wrong_load=True).valid(recovery, 100, 100), "short armed load accepted")
    original = reader.events
    for i, (order, event, value) in enumerate(original):
        for changed in ([], [(order, event, value + 1)], [original[i]] * 2):
            reader.events = original[:i] + changed + original[i + 1:]
            ensure(not reader.valid(recovery, 100, 100), f"accepted changed timer visit: {event}")
    reader.events = original
    recovery.events[1] = (31, "publish-request-7", 124)
    ensure(not reader.valid(recovery, 100, 100), "live sample before publication accepted")


def scheduled_client() -> None:
    symbols = {"client_stack": 0x4000, "client_state": 0x5000, "client_destination": 0x5080,
               "client_entry": 0x6000, "client_end": 0x7000, "scalar_client_call": 0x1000,
               "scalar_client_return": 0x1004, "scalar_client_scrub": 0x1100}
    visits = [(10000 * (i + 1), "visit", 1) for i in range(18)]
    recovery = [(1, "fault", 28), (190000, "fault", 28)]

    def client(*, extra_tag: bool = False, missing_clear: bool = False,
               third_party_store: bool = False) -> scalar_client.Observation:
        reader = scalar_client.Observation(symbols)
        for index, (order, stores) in enumerate((
                (2, ((48, 4, 11), (52, 4, 1), (56, 4, 7), (72, 1, 123), (0, 4, 1))),
                (81000, ((4, 4, 2), (84, 4, 0))),
                (171000, ((60, 4, 11), (64, 4, 2), (68, 4, 7), (76, 4, 0), (8, 4, 0))),
                (190001, ((128, 1, 124), (12, 4, 1), (80, 4, 0)))), start=1):
            regs = dict.fromkeys(range(32), (0, 0))
            for reg in (1, 2, 10, 11, 12, 13):
                regs[reg] = (1, 42)
            if extra_tag:
                regs[18] = (1, 42)
            regs[14] = (0, 1 if index == 1 else 2)
            reader.transition(order, 0x6000, 0x1000, regs)
            for step, (offset, width, value) in enumerate(stores, start=1):
                reader.write(order + step, 0x2000 if third_party_store else 0x6010,
                             (0x5000 + offset, width, 0, value))
            regs[10] = (0, index)
            reader.transition(order + 8, 0x1004, 0x6080, regs)
            for address in range(0x4000, 0x5000 - int(missing_clear) * 8, 8):
                reader.write(order + 9 + address - 0x4000, 0x1100, (address, 8, 0, 0))
        return reader

    reader = client()
    ensure(reader.valid(recovery, visits, 6000), f"valid client refused: {reader.events}")
    ensure(not reader.valid(recovery, visits, 3), "client acquired after retirement")
    for changed in (client(extra_tag=True), client(missing_clear=True), client(third_party_store=True)):
        ensure(not changed.valid(recovery, visits, 6000), "accepted invalid client authority or scrub")
    original = reader.events
    for index, (order, name, value) in enumerate(original):
        for changed_events in ([], [(order, name, value + 1)], [(order, name, value)] * 2):
            reader.events = original[:index] + changed_events + original[index + 1:]
            ensure(not reader.valid(recovery, visits, 6000), f"accepted changed client {name}")
    reader.events = original
    for early in (0x5000, 0x5080, 0x5081):
        changed = client()
        changed.write(1, 0x2000, (early, 1, 0, 123))
        ensure(not changed.valid(recovery, visits, 6000), "accepted early or foreign result")


def image_launch_controls() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        out = Path(temporary)
        elf = out / "interrupted.elf"
        source = out / "interrupted.s"
        source.write_bytes(b"expected assembly")
        elf.write_bytes(b"expected image")
        policy = b"expected manifest"
        bound = scalar_join.TargetCase(out / "sim", out / "profile", out, "interrupted",
            {}, (0, 0), (0, 0), {}, 40, 2, policy,
            {"image_sha256": scalar_join.receipts.digest(elf),
             "expected_manifest_sha256": scalar_join.receipts.digest_bytes(policy)},
            scalar_join.receipts.digest(source))
        with patch.object(boot, "boot_image") as run:
            for changed in ("manifest", "assembly", "image"):
                case = replace(bound, expected_manifest=b"stale") if changed == "manifest" else bound
                source.write_bytes(b"stale" if changed == "assembly" else b"expected assembly")
                elf.write_bytes(b"stale" if changed == "image" else b"expected image")
                try:
                    scalar_join.execute_case(case)
                except ValueError as error:
                    ensure("changed before launch" in str(error), f"unrelated substitution failure: {error}")
                else:
                    raise AssertionError(f"accepted substituted {changed}")
            run.assert_not_called()


def focused_producer() -> None:
    root = TOOLS.parent
    producer, simulator, receipt = root / "producer", root / "sim", root / "receipt"
    binding = {"schema": "focused", "full_model_acceptance": "pending",
               "bundled_model_tests": "not-run"}
    with patch.object(scalar_join.shared_simulator, "read", return_value=binding) as read:
        result = scalar_join._focused(root, producer, simulator, receipt)
    read.assert_called_once_with(root, simulator, receipt, producer)
    ensure(result == {**binding, "producer": str(producer)},
           "the focused probe must preserve the producing lane and its pending model verdict")
    ensure({"components/copy-service", "tools/vos/shared_simulator.py"} <= set(scalar_join.INPUTS),
           "missing copy or shared producer sources in the joined campaign")


def cases() -> list[Case]:
    return [Case("joined request publication and later acknowledgment chronology", wire_publication_order),
            Case("scalar retirement bitmap and acknowledgment observations", retirement_acknowledgment_observer),
            Case("scalar retirement reads the exact bitmap at its load instruction", retirement_readback_trace),
            Case("scalar retirement links the copy reset to exact clear stores", copy_reset_observer),
            Case("joined fixed supervisor/copy table", fixed_table),
            Case("joined independent manifest bytes and entry snapshots", manifest_trace_bytes),
            Case("joined serialized readonly-manifest fault and spoiled traces", manifest_permission_observer),
            Case("generated manifest loads and immutability across reactions", manifest_consumer_observations),
            Case("production manifest reaches real joined source generation", generated_pipeline),
            Case("installed join keeps all controls and the complete model receipt",
                 lambda: generated_pipeline(installed=True)),
            Case("focused recovery probe revalidates its narrow receipt",
                 lambda: generated_pipeline(installed=True, focused=True)),
            Case("ordinary scalar comparison keeps its manifest", lambda: generated_pipeline(False)),
            Case("joined manifest compile and execution drift refuse", generated_drift),
            Case("joined locked compiler refusal precedes target compilation", locked_producer_refusal),
            Case("only focused replay of the exact Q39 compiler selects the retained lock", retained_compiler_selection),
            Case("focused replay refuses compiler drift during qualification", retained_compiler_drift),
            Case("copy recovery requires exact interrupted and fresh transfers", interrupted_trace_controls),
            Case("two timer visits sample the fresh queue and preserve its registers", scheduled_queue_visits),
            Case("scheduled client rejects stale outcomes, excess grants and incomplete scrub", scheduled_client),
            Case("joined manifest, image and assembly drift block launch", image_launch_controls),
            Case("focused recovery binds the shared producer without promoting its verdict", focused_producer),
            Case("joined real boot observer streams target output and retains refusals", joined_boot_observer)]
