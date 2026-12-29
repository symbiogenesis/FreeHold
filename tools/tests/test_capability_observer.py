# SPDX-License-Identifier: Apache-2.0
"""Replay the [Sail captures](../../docs/implementation/retained-evidence/r2-capability-observer-20261212)
and distinguish load delivery from probe errors."""

import json
from collections.abc import Callable
from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from vos import asm, capability_traffic, image, jsonutil, receipts, rtltrace
from vos import capability_observer as observer

_BUNDLE = TOOLS.parent / "docs/implementation/retained-evidence/r2-capability-observer-20261212"


def _refuse(run: Callable[[], object], reason: str) -> None:
    try:
        run()
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason!r}, got {exc}")
        return
    raise AssertionError(f"accepted {reason}")


def _records(arm: str) -> list[str]:
    return (_BUNDLE / f"{arm}.trace").read_text(encoding="ascii").splitlines()


def _adjacent() -> str:
    return observer.adjacent_source((TOOLS.parent / "corpus/cap-memory.s").read_text(encoding="utf-8"))


def _replay() -> None:
    receipt = json.loads((_BUNDLE / "report.json").read_bytes(), object_pairs_hook=jsonutil.unique_object)
    ensure(receipt["rtl_executed"] is False, "the probe fixtures have no RTL execution")
    for arm in ("tagged", "filtered", "adjacent"):
        row = receipt["arms"][arm]
        adjacent = arm == "adjacent"
        workload = capability_traffic.Workload(2, arm == "filtered")
        source = _adjacent() if adjacent else workload.source()
        assembler = asm.Assembler(source, f"{arm}.s")
        sections, symbols, entry = assembler.assemble(record_sites=True)
        ensure(row["input"] == {
            f"{arm}.s": receipts.digest_bytes(source.encode()),
            f"{arm}.elf": receipts.digest_bytes(image.elf_bytes(sections, symbols, entry)),
        }, f"{arm}: changed program")
        records = _records(arm)
        ensure(receipts.digest(_BUNDLE / f"{arm}.trace") == row["trace_sha256"]
               and len(records) == row["trace_records"], f"{arm}: changed capture")
        observer.check_path(records, assembler.sites, symbols, adjacent=adjacent)
        if not adjacent:
            workload.check(records, assembler.sites, symbols)
        replay = observer.controls(records)
        ensure(json.loads(json.dumps(replay)) == row["observer"], f"{arm}: control replay changed")
        ensure(len(row["observer"]["detected"]) == (16 if adjacent else 8),
               f"{arm}: missing probe or delivery control")


def _samples() -> None:
    golden = _records("filtered")
    wire = rtltrace.carry_normalized_v2(golden)
    report = json.loads((_BUNDLE / "report.json").read_bytes(), object_pairs_hook=jsonutil.unique_object)
    first, last = (observer.Sample(**row) for row in report["arms"]["filtered"]["observer"]["samples"])
    observer.compare(golden, wire, [first, replace(last, source="forwarded")])
    for samples, reason in (
        ([first], "load observations"),
        ([first, last, last], "load observations"),
        ([last, first], "load identity"),
        ([first, first], "load identity"),
        ([first, replace(last, pc=first.pc)], "load identity"),
        ([first, replace(last, address=first.address)], "memory response"),
        ([first, replace(last, memory=last.memory ^ 1)], "memory response"),
        ([first, replace(last, destination=1)], "register delivery"),
        ([first, replace(last, delivered=last.delivered ^ 1)], "register delivery"),
    ):
        _refuse(partial(observer.compare, golden, wire, samples), reason)
    # Both tag defects still have a successful HTIF exit. Only one has a bad register.
    bad_write = wire.replace(b"X 13 0 ", b"X 13 1 ", 1)
    ensure(wire != bad_write, "the restricted load must write an untagged result")
    _refuse(lambda: observer.compare(golden, bad_write, [first, last]),
            f"retirement {first.order}: write probe")
    tagged = replace(first, delivered=first.memory)
    _refuse(lambda: observer.compare(golden, bad_write, [tagged, last]),
            f"retirement {first.order}: register delivery")


def _complete() -> None:
    golden = _records("tagged")
    frame = rtltrace.carry_normalized_v2(golden)
    receipt = json.loads((_BUNDLE / "report.json").read_bytes(), object_pairs_hook=jsonutil.unique_object)
    samples = [observer.Sample(**row) for row in receipt["arms"]["tagged"]["observer"]["samples"]]
    for changed, reason in (
        (frame[:-1], "torn"),
        (frame.replace(b"0000000000000000\n", b"0000000000000001\n", 1), "hart zero"),
        (rtltrace.carry_normalized_v2(golden[:-2]), "incomplete"),
        (rtltrace.carry_normalized_v2([*golden, *golden[-2:]]), "incomplete"),
        (rtltrace.carry_normalized_v2([*golden[:-1], golden[-1][:-1] + "3"]), "divergent"),
    ):
        _refuse(partial(observer.compare, golden, changed, samples), reason)


def _ordinary() -> None:
    assembler = asm.Assembler(_adjacent())
    _, symbols, _ = assembler.assemble(record_sites=True)
    captured = _records("adjacent")
    reads = [i for i, line in enumerate(captured) if line.startswith("R ")]
    for index in reads:
        changed = captured.copy()
        fields = changed[index].split()
        fields[3] = str(1 - int(fields[3]))
        changed[index] = " ".join(fields)
        _refuse(partial(observer.check_path, changed, assembler.sites, symbols, adjacent=True),
                "adjacent-granule")
    _refuse(lambda: observer.check_path(captured[2:], assembler.sites, symbols, adjacent=True),
            "unexpected workload retirement")
    _refuse(lambda: observer.adjacent_source("li gp, 4\nli gp, 0\n"), "ordered granule")


def cases() -> list[Case]:
    return [
        Case("replay-sail-arms", _replay),
        Case("load-identity-and-delivery", _samples),
        Case("complete-frame", _complete),
        Case("ordinary-store-tag-and-neighbour", _ordinary),
    ]
