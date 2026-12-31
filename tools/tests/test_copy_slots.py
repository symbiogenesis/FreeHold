# SPDX-License-Identifier: Apache-2.0
"""Exercise [slot observations](../vos/copy_slots.py#Observer) on both measured images."""

import gzip
from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_copy_measurement import _ARCHIVE, _bound
from vos import (
    copy_activation,
    copy_measurement,
    copy_replay,
    copy_slots,
    copy_work,
    receipts,
    ring,
    trace,
)


def _controls() -> None:
    root = TOOLS.parent
    product = copy_replay._load(root, {})
    world = ring.declaration(root)["worlds"][0]
    row, expected = _bound("lower", world)
    base = product.record["layouts"]["lower"]["entry"] + copy_activation.SERVICE_OFFSET
    sites = row["sites"]
    elf = gzip.decompress((_ARCHIVE / "lower.elf.gz").read_bytes())
    raw = gzip.decompress((_ARCHIVE / "lower.log.gz").read_bytes())
    _, divisor = copy_measurement.timebase((root / "model/config/verifiedos.json").read_bytes())
    visits = copy_measurement.schedule(world, wrap=False)
    first = expected.layout.ring_base + 16

    def change(old: bytes, new: bytes) -> None:
        mutant = raw.replace(old, new, 1)
        ensure(mutant != raw, f"missing slot control {old!r}")
        binding = replace(expected, raw_trace_sha256=receipts.digest_bytes(mutant))
        slots = copy_slots.Observer(product.config, expected.layout, sites)
        work = copy_work.Observer(product, base, sites["begin_clock"], expected.layout.drain_checkpoint)
        observed = copy_measurement.measure(elf, mutant, binding, sites, visits, world, divisor=divisor,
                                            instruction=work.record, traffic=slots.record)
        work.finish(visits, observed, divisor)
        _refused(partial(slots.finish, work.calls, observed["response"]["deliveries"]), "measured slot effect")

    # Leave the charge, header, client and retirement evidence intact.
    for kind, offset, width, value in (("W", 0, 4, 3), ("W", 4, 4, 1), ("R", 24, 1, 1),
                                       ("W", 16, 8, 1), ("R", 12 + 24 + product.config.maximum, 4, 1)):
        line = f"{kind} {first + offset:016X} {width} 0 {value:0{width * 2}X}".encode()
        change(line, line[:-1] + f"{value ^ 1:X}".encode())
    reset = f"W {first:016X} 4 0 00000000\n".encode()
    change(reset, b"")
    change(reset, reset * 2)
    source = f"R {sites['balance'] + 8:016X} 1 0 02".encode()
    change(source, source[:-1] + b"3")


def _full_queue() -> None:
    root = TOOLS.parent
    product = copy_replay._load(root, {})
    world = ring.declaration(root)["worlds"][0]
    row, expected = _bound("upper", world)
    slots = copy_slots.Observer(product.config, expected.layout, row["sites"])
    submission = expected.layout.submit
    first = expected.layout.ring_base + 16
    visits = copy_measurement.schedule(world, wrap=True)
    refused = 1 + product.config.capacity + sum(v.count for v in visits if v.offered < product.config.capacity)
    # Locate and replay the first real refusal. Preserve the index snapshot
    # and insert a slot write where the full-queue branch must return.
    start = pc = order = attempts = 0
    with gzip.open(_ARCHIVE / "upper.log.gz", "rt", encoding="utf-8") as stream:
        for event in map(trace.parse_commit_line, stream):
            if event is None:
                continue
            kind, step, fields, _ = event
            if step is not None:
                order, pc = step, fields[0]
                if pc == submission.start:
                    attempts += 1
                    start = order
                if pc == submission.stop and attempts == refused:
                    break
            elif attempts == refused:
                slots.record(order, pc, kind, fields)
    ensure(attempts == refused and start < order, "missed full-queue refusal")
    call = copy_work.Call("vos_copy_submit", start, order)
    expected_read: list[copy_slots.Effect] = [("R", first - 8, 4, product.config.generation)]
    observed = slots.events.copy()
    slots._match(call, order, expected_read)
    slots.events = observed
    slots.record(order - 1, pc, "W", (first, 4, 0, 0))
    _refused(partial(slots._match, call, order, expected_read), "extra measured slot")


def cases() -> list[Case]:
    return [Case("rehashed source, live identifier, slot state, reader and payload changes", _controls),
            Case("refused submission reads the generation without touching any slot", _full_queue)]
