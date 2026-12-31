# SPDX-License-Identifier: Apache-2.0
"""Check independent predictions on a [timed visit](../vos/copy_visit_replay.py#Observer)."""

import gzip
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_copy_measurement import _ARCHIVE, _bound
from vos import (
    copy_activation,
    copy_measurement,
    copy_replay,
    copy_slots,
    copy_visit_replay,
    copy_work,
    ring,
    trace,
)


def _controls() -> None:
    root = TOOLS.parent
    product = copy_replay._load(root, {})
    world = ring.declaration(root)["worlds"][0]
    row, inputs = _bound("lower", world)
    layout, sites = inputs.layout, row["sites"]
    base = product.record["layouts"]["lower"]["entry"] + copy_activation.SERVICE_OFFSET
    visits = copy_measurement.schedule(world, wrap=False)[:2]
    records: list[tuple[int, int, str, tuple[int, ...]]] = []
    pc = order = 0
    with gzip.open(_ARCHIVE / "lower.log.gz", "rt", encoding="utf-8") as stream:
        for event in map(trace.parse_commit_line, stream):
            if event is None:
                continue
            kind, step, fields, _ = event
            if step is not None:
                pc, order = fields[0], step
            if kind in ("I", "R", "W"):
                records.append((order, pc, kind, fields))
            if kind == "W" and fields[0] == sites["delivered"]:
                break

    def check(change: str) -> None:
        work = copy_work.Observer(product, base, sites["begin_clock"], layout.drain_checkpoint)
        slots = copy_slots.Observer(product.config, layout, sites)
        reader = copy_visit_replay.Observer(work, slots, product.config, layout, sites, visits)
        for record in records:
            order, pc, kind, fields = record
            if kind == "I":
                if change == "branch" and pc == layout.initialize.start + 4:
                    # The zero-generation branch leads to a real refusal return.
                    pc = layout.initialize.stop
                reader.instruction(order, pc, fields[1])
                continue
            address, width, tag, value = fields
            if work.lo <= pc < work.hi and kind == "W":
                if change == "delivery" and address == sites["delivered"]:
                    value ^= 1
                if address >= sites["__vos_stack"]:
                    if change == "cursor" and tag:
                        value ^= 8
                    if change == "scalar" and not tag:
                        value ^= 1
                    if change == "tag" and tag:
                        tag = 0
                    if change == "shift":
                        order += 1
                    if change == "missing":
                        continue
            reader.traffic(order, pc, kind, (address, width, tag, value))
        ensure(records[-1][2:] == ("W", (sites["delivered"], 1, 0, 1)), "missing first delivery")
        _refused(reader.finish, "incomplete timed copy")

    check("")
    _refused(partial(check, "branch"), "decoded copy path")
    _refused(partial(check, "missing"), "missing decoded memory")
    for change in ("cursor", "scalar", "tag", "shift", "delivery"):
        _refused(partial(check, change), "decoded copy memory")


def cases() -> list[Case]:
    return [Case("decoded branch, stack cursor, scalar, tag, order and delivery", _controls)]
