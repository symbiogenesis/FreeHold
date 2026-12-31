# SPDX-License-Identifier: Apache-2.0
"""Exercise [call attribution](../vos/copy_work.py#Observer) at the first retained empty visit."""

import gzip
from collections import Counter
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_copy_measurement import _ARCHIVE, _bound
from vos import copy_activation, copy_measurement, copy_replay, copy_work, ring, ring_measurement


def _prefix() -> None:
    root = TOOLS.parent
    product = copy_replay._load(root, {})
    world = ring.declaration(root)["worlds"][0]
    lower, _ = _bound("lower", world)
    base = product.record["layouts"]["lower"]["entry"] + copy_activation.SERVICE_OFFSET
    begin, end = lower["sites"]["begin_clock"], lower["layout"]["drain_checkpoint"]
    _, divisor = copy_measurement.timebase((root / "model/config/verifiedos.json").read_bytes())
    schedule = copy_measurement.schedule(world, wrap=False)[:1]
    report = {"visits": lower["visits"][:1], "charges": lower["charges"][:1],
              "response": {"deliveries": [], "bursts": []}}
    words = []
    with gzip.open(_ARCHIVE / "lower.log.gz", "rt", encoding="utf-8") as trace:
        for line in trace:
            if line.startswith("I "):
                _, _, address, raw = line.split()
                pc = int(address, 16)
                words.append((pc, int(raw, 16)))
                if pc == end:
                    break

    def observe(sequence: list[tuple[int, int]]) -> copy_work.Observer:
        reader = copy_work.Observer(product, base, begin, end)
        for order, (pc, raw) in enumerate(sequence):
            reader.record(order, pc, raw)
        return reader

    good = observe(words)
    result = good.finish(schedule, report, divisor)
    ensure(result["public_calls"] == 2 and result["visits"][0]["requests"] == 0, "lost empty drain")
    init, take = good.calls
    # Change a return PC while retaining a word at an actual caller instruction.
    redirected = words.copy()
    redirected[init.end] = words[init.end + 1]
    _refused(partial(observe, redirected), "wrong copy continuation")
    header = next(pc for pc, (name, _) in good.limits.items() if name == "vos_copy_init_generation_slots")
    indices = [i for i, (pc, _) in enumerate(words) if pc == header]
    extra = words[:indices[-1]] + words[indices[-2]:]
    _refused(partial(observe, extra), "exceeded its header visit limit")
    gap = observe(words[:take.begin - 1] + words[take.end:])
    _refused(partial(gap.finish, schedule, report, divisor), "charge window")
    missing = observe(words)
    missing.calls.pop()
    _refused(partial(missing.finish, schedule, report, divisor), "missing or misplaced")
    partial_call = observe(words[:take.end - 1])
    _refused(partial(partial_call.finish, schedule, report, divisor), "missing return")


def _overlap() -> None:
    """Count each instruction separately across two overlapping responses."""
    calls = [copy_work.Call(role, begin, end) for role, begin, end in (
        ("prepare_sleep", 1, 4), ("submit", 6, 13), ("notify", 14, 16), ("submit", 17, 23),
        ("notify", 24, 26), ("refused_submit", 28, 33), ("take", 35, 41), ("take", 46, 53))]
    end = 58
    owners = ["caller"] * end
    for call in calls:
        for order in range(call.begin, call.end):
            owners[order] = call.routine
    charge = dict.fromkeys(ring_measurement.COST_FIELDS, 1)
    for divisor in (1, 2, 3, 5, 8, 64):
        ledger = copy_work._Ledger(divisor)
        offers = []
        for call in calls:
            ledger.call(call.routine, call)
            if call.routine == "submit":
                offers.append(ledger.offer(call, 2))
            if call.routine != "take":
                continue
            offer = offers.pop(0)
            publication = offer.submit.begin + 1
            tail = call.end - 3
            client = call.end + 2
            row = {"arm_order": 2, "publication_order": publication, "exchange_order": publication + 1,
                   "tail_order": tail, "client_order": client,
                   "wait_ticks": call.begin // divisor - publication // divisor,
                   "tail_ticks": tail // divisor - publication // divisor,
                   "client_ticks": client // divisor - publication // divisor}
            ledger.response(offer, call, 0, end, row, charge)
            account = ledger.requests[-1]
            instructions: Counter[str] = Counter()
            ticks: Counter[str] = Counter()
            for order in range(publication, client):
                role = "wait_" + owners[order] if order < call.begin else (
                    "to_tail" if order < tail else "return" if order < call.end else "observation")
                instructions[role] += 1
                if (order + 1) % divisor == 0:
                    ticks[role] += 1
            ensure(instructions == Counter(account["instructions"]) and ticks == Counter(account["ticks"]),
                   "per-instruction response account differs")
            for key, value in (("arm_order", 3), ("publication_order", 1), ("client_order", tail),
                               ("exchange_order", publication), ("client_ticks", row["client_ticks"] + 1)):
                bad = {**row, key: value}
                _refused(partial(ledger.response, offer, call, 0, end, bad, charge), "copy")
        _refused(partial(ledger.call, "take", calls[-1]), "overlaps")
        total = ledger.finish(end, 1)
        ensure(Counter(total["instructions"]) == Counter(owners)
               and Counter(total["ticks"]) == Counter(owners[divisor - 1::divisor])
               and len(total["requests"]) == 2, "overlapping waits inflated the workload")
    overlap = copy_work._Ledger(2)
    overlap.call("submit", calls[1])
    _refused(partial(overlap.call, "submit", calls[1]), "overlapping measured copy calls")


def cases() -> list[Case]:
    return [Case("empty drain, redirected return, extra iteration, missing take and charge window", _prefix),
            Case("overlapping response work against independent tick and instruction counts", _overlap)]
