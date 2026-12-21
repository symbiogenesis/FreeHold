# SPDX-License-Identifier: Apache-2.0
"""Deterministic release histories on the same raster and queue grant as the C trial."""

from dataclasses import replace
from itertools import product

from tests.harness import Case, ensure
from tests.test_raster_export import FULL, SAMPLES, source
from vos.disclosure_history import (
    Grant,
    History,
    Observation,
    Prefix,
    Slot,
    TimingRight,
    World,
    check_histories,
)
from vos.raster_export import project

GRANT = Grant(7, 1, 1, 71, 11, 31, 41, 42, 36)
RIGHT = TimingRight(site=0, recipient=41, resolution=10, first=10, last=29)
SCHEDULE = (Slot(7, 0), Slot(7, 0, GRANT, (RIGHT,)), Slot(8, 1, rights=(RIGHT,)))
QUIET = Observation((), None, (), (), 5, 1, 0, 0)
type Cohort = dict[World, History]


def _cohort() -> Cohort:
    traces: Cohort = {}
    for hidden, visible, early, later in product(range(2), repeat=4):
        raw = source(label=bytes([hidden]), raw=SAMPLES[:-2] + bytes([17 + visible, 255]))
        first = 10 + 10 * early + hidden
        second = 10 + 10 * later + hidden
        world = World(raw, FULL, ((first,), (first,), (second,)))
        wire = project(raw, FULL).canonical()
        # The observer learns the red channel at delivery and uses it next slot.
        sent = replace(QUIET, packet=(GRANT, wire), timestamps=((0, 41, early + 1),),
                       metadata=(wire[-1],))
        after = replace(QUIET, requests=(17 + visible,), timestamps=((0, 41, later + 1),),
                        restarts=1, stopped=True)
        traces[world] = (QUIET, sent, after)
    return traces


def _refuse(reason: str, traces: Cohort, schedule: tuple[Slot, ...] = SCHEDULE, *,
            population: tuple[World, ...] | None = None, life: int = 2, interval: int = 1) -> None:
    worlds = tuple(traces) if population is None else population
    try:
        check_histories(schedule, worlds, traces, lifetime_bits=life, interval_bits=interval)
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason}, got {error}")
        return
    raise AssertionError(f"unexpected acceptance of {reason}")


def _lifetime() -> None:
    traces = _cohort()
    counts = check_histories(SCHEDULE, tuple(traces), traces, lifetime_bits=2, interval_bits=1)
    ensure(counts == (Prefix(0, 1, 1), Prefix(1, 2, 2), Prefix(2, 4, 2)),
           f"wrong joint counts {counts}")
    _refuse("lifetime budget exceeded at slot 2", traces, life=1)
    _refuse("interval budget exceeded at slot 1", traces, interval=0)
    same = (*SCHEDULE[:2], replace(SCHEDULE[2], interval=0))
    _refuse("interval budget exceeded at slot 2", traces, same)
    worlds = tuple(traces)
    _refuse("world population", traces, population=worlds[:-1])
    _refuse("world population", traces, population=(*worlds, worlds[0]))
    traces.pop(worlds[0])
    _refuse("world population", traces, population=worlds)
    _refuse("world population", {})
    _refuse("invalid observation", traces, life=-1)
    _refuse("invalid observation", traces, interval=True)


def _content_only() -> None:
    traces = _cohort()
    content = tuple(replace(slot, rights=()) for slot in SCHEDULE)
    _refuse("unauthorized timing", traces, content)
    clean = {w: tuple(replace(x, timestamps=()) for x in t) for w, t in traces.items()}
    counts = check_histories(content, tuple(clean), clean, lifetime_bits=0, interval_bits=0)
    ensure(all(result.lifetime_transcripts == 1 for result in counts), "content spent timing")
    for field in ("duration", "progress", "faults", "restarts", "stopped"):
        varied: Cohort = {}
        for world, history in clean.items():
            start, send, last = history
            # Compare identical observer actions even after divergent deliveries.
            stop = replace(last, requests=())
            if world.source[-2] == 18:
                if field == "stopped":
                    stop = replace(stop, stopped=False)
                else:
                    send = replace(send, **{field: 9})
            varied[world] = (start, send, stop)
        _refuse("protected platform", varied, content)
    # Leak the visible bit *before* it was released. The full transcript would
    # contain enough information to excuse this if only its final prefix were tested.
    early: Cohort = {w: (replace(t[0], metadata=(w.source[-2],)), *t[1:])
                     for w, t in clean.items()}
    _refuse("unsimulatable metadata at slot 0", early, content)


def _mutations() -> None:
    traces = _cohort()
    world = next(iter(traces))
    start, send, stop = traces[world]
    wire = project(world.source, FULL).canonical()
    for event, reason in (
        (replace(send, requests=(1,)), "noncausal observer"),
        (replace(send, packet=None), "missing authorized delivery"),
        (replace(send, packet=(GRANT, wire + b"x")), "wrong payload"),
        (replace(send, packet=(replace(GRANT, recipient=77), wire)), "authority"),
        (replace(send, metadata=(1, 1)), "unsimulatable metadata"),
        (replace(send, duration=4), "protected platform"),
        (replace(send, timestamps=((0, 41, 10),)), "unauthorized timing"),
        (replace(send, timestamps=((0, 42, 1),)), "unauthorized timing"),
        (replace(send, timestamps=send.timestamps * 2), "unauthorized timing"),
        (replace(send, timestamps=()), "unauthorized timing"),
        (replace(send, stopped=True), "event after termination"),
    ):
        _refuse(reason, {**traces, world: (start, event, stop)})
    _refuse("incomplete public horizon", {**traces, world: (start, send)})
    _refuse("stale grant", traces, (*SCHEDULE[:2], replace(SCHEDULE[2], grant=GRANT)))
    for bad, reason in ((replace(RIGHT, first=11), "outside timing authority"),
                        (replace(RIGHT, site=1), "missing timing source"),
                        (replace(RIGHT, resolution=0), "invalid observation")):
        _refuse(reason, traces, (SCHEDULE[0], replace(SCHEDULE[1], rights=(bad,)), SCHEDULE[2]))


def _correlation() -> None:
    # Two individual one-bit channels. For either secret each marginal has
    # the same support. The pair determines both secret and mask.
    slots = (Slot(7, 0, rights=(RIGHT, replace(RIGHT, site=1, recipient=42))),)
    traces: Cohort = {}
    for secret, mask in product(range(2), repeat=2):
        pair = mask, mask ^ secret
        arrivals = tuple(10 + 10 * bit for bit in pair)
        world = World(source(label=bytes([secret, mask])), FULL, (arrivals,))
        traces[world] = (replace(QUIET, timestamps=((0, 41, 1 + mask), (1, 42, 1 + pair[1]))),)
    counts = check_histories(slots, tuple(traces), traces, lifetime_bits=2, interval_bits=2)
    ensure(counts == (Prefix(0, 4, 4),), "coalition support lost correlation")
    _refuse("lifetime budget", traces, slots, life=1, interval=2)
    repeated = tuple(replace(x, rights=(RIGHT, RIGHT)) for x in slots)
    _refuse("invalid timing scope", traces, repeated)
    # Silence at different positions is observable even with identical flattened stamps.
    sparse: Cohort = {}
    sent = replace(QUIET, timestamps=((0, 41, 1),))
    for absent in (0, 1):
        arrivals = tuple((None,) if i == absent else (12,) for i in range(2))
        w = World(source(), FULL, arrivals)
        sparse[w] = (QUIET, sent) if absent == 0 else (sent, QUIET)
    _refuse("lifetime budget", sparse, (Slot(7, 0, rights=(RIGHT,)),) * 2, life=0)


def cases() -> list[Case]:
    return [Case("joint_prefix_and_renewal", _lifetime),
            Case("content_and_timing_separation", _content_only),
            Case("adaptive_and_binding_refusals", _mutations),
            Case("correlation_and_silence", _correlation)]
