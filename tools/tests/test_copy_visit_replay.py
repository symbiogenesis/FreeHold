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
    _, divisor = copy_measurement.timebase((root / "model/config/verifiedos.json").read_bytes())
    records: list[tuple[int, int, str, tuple[int, ...]]] = []
    pc = order = 0
    with gzip.open(_ARCHIVE / "lower.log.gz", "rt", encoding="utf-8") as stream:
        for event in map(trace.parse_commit_line, stream):
            if event is None:
                continue
            kind, step, fields, _ = event
            if step is not None:
                pc, order = fields[0], step
            records.append((order, pc, kind, fields))
            if kind == "W" and fields[0] == sites["delivered"]:
                break

    def check(change: str) -> None:
        work = copy_work.Observer(product, base, sites["begin_clock"], layout.drain_checkpoint)
        slots = copy_slots.Observer(product.config, layout, sites)
        reader = copy_visit_replay.Observer(work, slots, product.config, layout, sites, visits, divisor)
        fallthrough = None
        for record in records:
            order, pc, kind, fields = record
            if kind == "I":
                if change == "branch" and pc == layout.initialize.start + 4:
                    # The zero-generation branch leads to a real refusal return.
                    pc = layout.initialize.stop
                if change == "budget-branch" and pc < work.lo:
                    if fallthrough is not None:
                        pc = fallthrough
                    if fields[1] & 0x707F == 0x7063:
                        fallthrough = pc + 4
                reader.instruction(order, pc, fields[1])
                continue
            if kind not in ("R", "W"):
                reg, tag, value = fields
                if work.lo <= pc < work.hi and kind == "X":
                    if change == "permission" and tag:
                        value ^= 1 << 59
                    if change == "omit":
                        continue
                    if change == "extra":
                        reader.traffic(order, pc, kind, fields)
                    if change == "late":
                        order += 1
                    if change == "integer" and not tag:
                        value ^= 1
                elif kind == "X":
                    if change == "grant" and reg == 10 and tag and value >> 59 == 2:
                        value ^= 1 << 59
                    if change == "target" and reg == 5 and tag:
                        value ^= 4
                    if change == "generation" and reg == 11:
                        value ^= 1
                    if change == "clock" and pc == sites["begin_clock"]:
                        value ^= 1
                    if change == "skip-link" and reg == 1:
                        continue
                reader.traffic(order, pc, kind, (reg, tag, value))
                continue
            address, width, tag, value = fields
            if (change == "debit" and address == sites["balance"] and kind == "W"
                    and value == world["ring"]["slot_budget"] - 1):
                value += 1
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
                    if change == "spill" and tag:
                        value ^= 1 << 59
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
    for change in ("cursor", "scalar", "tag", "shift", "delivery", "spill"):
        _refused(partial(check, change), "decoded copy memory")
    _refused(partial(check, "omit"), "missing decoded register")
    for change in ("permission", "late", "extra", "integer"):
        _refused(partial(check, change), "decoded copy register")
    for change in ("grant", "target", "generation", "clock"):
        _refused(partial(check, change), "timed caller X effect")
    _refused(partial(check, "budget-branch"), "timed caller path")
    _refused(partial(check, "skip-link"), "missing timed caller effect")
    _refused(partial(check, "debit"), "timed caller W effect")


def cases() -> list[Case]:
    return [Case("timed caller branches and grants, service register writes, memory and delivery", _controls)]
