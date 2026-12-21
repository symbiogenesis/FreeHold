# SPDX-License-Identifier: Apache-2.0
"""Finite [coalition trial](../../components/trusted-screen/README.md#joint-history-trial).

One public schedule, initial view, deterministic observer and asset lifetime
per trial. The independent policy fixes the entire population and projections.
"""

from dataclasses import dataclass

from vos.raster_export import Crop, project

type Values = tuple[int, ...]


def _numbers(values: Values, minimum: int = 0) -> None:
    if type(values) is not tuple or any(type(n) is not int or n < minimum for n in values):
        raise ValueError("invalid observation or policy field")


@dataclass(frozen=True)
class Grant:
    generation: int
    serial: int
    principal: int
    request_id: int
    session: int
    snapshot: int
    recipient: int
    destination: int
    ceiling: int

    def validate(self) -> None:
        _numbers((self.principal,))
        _numbers((self.generation, self.serial, self.request_id, self.session,
                  self.snapshot, self.recipient, self.destination, self.ceiling), 1)


@dataclass(frozen=True)
class TimingRight:
    """One event at one source occurrence. Absence is a distinct licensed outcome."""

    site: int
    recipient: int
    resolution: int
    first: int
    last: int


@dataclass(frozen=True)
class Slot:
    generation: int
    interval: int
    grant: Grant | None = None
    rights: tuple[TimingRight, ...] = ()


@dataclass(frozen=True)
class World:
    source: bytes
    crop: Crop
    # One row per public slot, with distinct source occurrence indices.
    arrivals: tuple[tuple[int | None, ...], ...]


type Stamp = tuple[int, int, int]
type Disclosures = tuple[Stamp, ...]
type Packet = tuple[Grant, bytes] | None


@dataclass(frozen=True)
class Observation:
    requests: Values
    packet: Packet
    timestamps: Disclosures
    metadata: Values
    duration: int
    progress: int
    faults: int
    restarts: int
    stopped: bool = False

    def protected(self) -> Values:
        return self.duration, self.progress, self.faults, self.restarts, int(self.stopped)


type History = tuple[Observation, ...]

_STOPPED = Observation((), None, (), (), 0, 0, 0, 0, True)


@dataclass(frozen=True)
class Prefix:
    slot: int
    lifetime_transcripts: int
    interval_transcripts: int


def _policy(schedule: tuple[Slot, ...], lifetime_bits: int, interval_bits: int) -> None:
    _numbers((lifetime_bits, interval_bits))
    if not schedule:
        raise ValueError("empty schedule")
    handles: set[tuple[int, int]] = set()
    prior_generation = prior_interval = 0
    for slot in schedule:
        _numbers((slot.generation,), 1)
        _numbers((slot.interval,))
        if slot.generation < prior_generation or slot.interval < prior_interval:
            raise ValueError("regressing schedule")
        prior_generation, prior_interval = slot.generation, slot.interval
        if slot.grant is not None:
            slot.grant.validate()
            handle = slot.grant.generation, slot.grant.serial
            if handle in handles or handle[0] != slot.generation:
                raise ValueError("reused or stale grant")
            handles.add(handle)
        sites: set[tuple[int, int]] = set()
        for right in slot.rights:
            _numbers((right.site, right.first, right.last))
            _numbers((right.recipient, right.resolution), 1)
            key = right.site, right.recipient
            if right.first > right.last or key in sites:
                raise ValueError("invalid timing scope")
            sites.add(key)


def _disclose(slot: Slot, arrivals: tuple[int | None, ...]) -> Disclosures:
    stamps: list[Stamp] = []
    for arrival in arrivals:
        if arrival is not None:
            _numbers((arrival,))
    for right in slot.rights:
        if right.site >= len(arrivals):
            raise ValueError("missing timing source")
        arrival = arrivals[right.site]
        if arrival is None:
            continue
        if not right.first <= arrival <= right.last:
            raise ValueError("outside timing authority")
        stamps.append((right.site, right.recipient, arrival // right.resolution))
    return tuple(stamps)


def _validate(slot: Slot, obs: Observation, stamps: Disclosures, payload: bytes) -> None:
    _numbers(obs.requests)
    _numbers(obs.metadata)
    if type(obs.stopped) is not bool:
        raise ValueError("invalid stopping observation")
    _numbers(obs.protected())
    if obs.packet is not None:
        actual, wire = obs.packet
        actual.validate()
        if (slot.grant != actual or type(wire) is not bytes or wire != payload
                or len(wire) > actual.ceiling):
            raise ValueError("wrong payload or authority")
    elif slot.grant is not None:
        raise ValueError("missing authorized delivery")
    for stamp in obs.timestamps:
        _numbers(stamp)
    if obs.timestamps != stamps:
        raise ValueError("unauthorized timing projection")


def check_histories(
    schedule: tuple[Slot, ...], population: tuple[World, ...], traces: dict[World, History],
    *, lifetime_bits: int, interval_bits: int,
) -> tuple[Prefix, ...]:
    """Return exact support sizes. Reject a missing world, slot or functional dependency."""
    _policy(schedule, lifetime_bits, interval_bits)
    if not population or len(set(population)) != len(population) or set(population) != traces.keys():
        raise ValueError("world population mismatch")
    payloads: dict[World, bytes] = {}
    for world in population:
        trace = traces[world]
        if len(world.arrivals) != len(schedule) or len(trace) != len(schedule):
            raise ValueError("incomplete public horizon")
        for i in range(1, len(trace)):
            if trace[i-1].stopped and trace[i] != _STOPPED:
                raise ValueError("event after termination")
        payloads[world] = project(world.source, world.crop).canonical()

    results: list[Prefix] = []
    start = 0
    for index, slot in enumerate(schedule):
        if index and slot.interval != schedule[index-1].interval:
            start = index
        # Maps are shared across worlds. A different key at a later instant
        # cannot repair inconsistent decisions at an earlier prefix.
        strategy: dict[History, Values] = {}
        simulator: dict[tuple[tuple[Values, Packet, Disclosures], ...], Values] = {}
        platform: dict[tuple[Values, ...], Values] = {}
        lifetime: set[tuple[Disclosures, ...]] = set()
        interval: set[tuple[Disclosures, ...]] = set()
        for world, trace in traces.items():
            obs = trace[index]
            stamps = _disclose(slot, world.arrivals[index])
            _validate(slot, obs, stamps, payloads[world])
            if strategy.setdefault(trace[:index], obs.requests) != obs.requests:
                raise ValueError(f"noncausal observer at slot {index}")
            prefix = trace[:index + 1]
            inputs = tuple((x.requests, x.packet, x.timestamps) for x in prefix)
            if simulator.setdefault(inputs, obs.metadata) != obs.metadata:
                raise ValueError(f"unsimulatable metadata at slot {index}")
            # Even a permitted timestamp cannot authorize an extra stall or fault.
            fixed = tuple(x.requests for x in prefix)
            if platform.setdefault(fixed, obs.protected()) != obs.protected():
                raise ValueError(f"protected platform difference at slot {index}")
            disclosures = tuple(x.timestamps for x in prefix)
            lifetime.add(disclosures)
            interval.add(disclosures[start:])
        if (len(lifetime) - 1).bit_length() > lifetime_bits:
            raise ValueError(f"lifetime budget exceeded at slot {index}")
        if (len(interval) - 1).bit_length() > interval_bits:
            raise ValueError(f"interval budget exceeded at slot {index}")
        results.append(Prefix(index, len(lifetime), len(interval)))
    return tuple(results)
