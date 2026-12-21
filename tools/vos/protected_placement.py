# SPDX-License-Identifier: Apache-2.0
"""Check one bounded display graph against a separate inventory and the scalar memory map.

[Placement contract](../../docs/implementation/contracts/protected-placement.md).
The inventory supplies the trusted identities and bounds. Their correspondence
to installed software and hardware, pixel semantics and physical protection
require independent evidence.
"""

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from vos import memory_planner as planner
from vos import receipts, socmap

_PRIVATE = frozenset({"document", "media", "saved", "credential", "pad", "key", "derivation",
                      "private", "frame", "line"})
_EXPOSED = frozenset({"capture", "diagnostic", "backup", "public", "test"})
_ROLES = _PRIVATE | _EXPOSED | {"buffer", "arena", "dma", "spill"}
_TRANSFERS = frozenset({"copy", "save", "restore", "dma", "encode", "share", "project", "line"})
_GRANULE = 8


@dataclass(frozen=True)
class Site:
    name: str
    role: str


@dataclass(frozen=True)
class Extent:
    site: Site
    address: int
    size: int


@dataclass(frozen=True)
class Transfer:
    source: str
    destination: str
    kind: str
    tick: int
    projection: str = ""


@dataclass(frozen=True)
class Scan:
    source: str
    projection: str
    display: str
    session: str
    observer: str
    start: int
    end: int


@dataclass(frozen=True)
class Inventory:
    configuration_sha256: str
    instance: planner.Instance
    pool_bases: dict[str, int]
    sites: tuple[Site, ...]
    transfers: tuple[Transfer, ...]
    authorized: Scan
    deadline: int
    bytes_per_tick: int


@dataclass(frozen=True)
class Observation:
    copies: tuple[Extent, ...]
    transfers: tuple[Transfer, ...]
    scans: tuple[Scan, ...]


@dataclass(frozen=True)
class Trial:
    inputs_sha256: str
    protected: tuple[str, ...]
    reserved_bytes: int
    transfer_bytes: int
    peak_bytes_per_tick: int
    finish_tick: int


def _require(condition: bool, why: str) -> None:
    if not condition:
        raise ValueError(why)


def _number(value: int, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= planner.MAX_INTEGER


def _identity(*values: str) -> bool:
    return all(type(v) is str and v and v == v.strip() for v in values)


def _live(buffer: planner.Buffer, start: int, end: int) -> bool:
    return any(lo <= start and end <= hi for lo, hi in buffer.intervals)


def _granules(extent: Extent) -> tuple[int, int]:
    end = extent.address + extent.size
    return extent.address - extent.address % _GRANULE, end + (-end % _GRANULE)


def _layout(inventory: Inventory, placement: planner.Placement, graph: Observation,
            regions: list[socmap.Region]) -> tuple[dict[str, Extent], set[str]]:
    instance = inventory.instance
    findings = planner.check_placement(instance, placement)
    _require(not findings, "planner refused: " + ", ".join(findings))
    bases = inventory.pool_bases
    _require(set(bases) == {pool.id for pool in instance.pools}, "physical pool census")
    classes: dict[str, bool] = {}
    previous_end = 0
    for base in bases.values():
        _require(_number(base) and base % _GRANULE == 0, "unaligned physical pool")
    for pool in sorted(instance.pools, key=lambda p: bases[p.id]):
        start = bases[pool.id]
        end = start + pool.capacity
        _require(start >= previous_end and start < end and end % _GRANULE == 0,
                 "overlapping or partial physical pool")
        owners = [r for r in regions if r.base <= start and end <= r.base + r.size]
        _require(len(owners) == 1 and not owners[0].io and owners[0].readable and owners[0].writable,
                 f"{pool.id}: require one read/write main memory range")
        classes[pool.id] = owners[0].first_class
        previous_end = end

    sites = {s.name: s for s in inventory.sites}
    copies = {c.site.name: c for c in graph.copies}
    _require(len(sites) == len(inventory.sites) and len(copies) == len(graph.copies)
             and sites.keys() == copies.keys() == {b.id for b in instance.buffers},
             "incomplete or duplicate copy inventory")
    by_id = {r["id"]: r for r in placement}
    bulk = set()
    for buffer in instance.buffers:
        name = buffer.id
        site, extent = sites[name], copies[name]
        _require(_identity(name, site.role) and site.role in _ROLES and site == extent.site,
                 f"{name}: copy identity")
        _require(bool(buffer.intervals), f"{name}: missing lifetime")
        row = by_id[name]
        pool_id = row["pool"]
        _require(_number(extent.address) and _number(extent.size, 1)
                 and extent.address == bases[pool_id] + row["offset"]
                 and extent.address % buffer.alignment == 0 and extent.size == buffer.size,
                 f"{name}: physical extent")
        if not classes[pool_id]:
            bulk.add(name)
    return copies, bulk


def _closure(copies: dict[str, Extent], transfers: tuple[Transfer, ...]) -> set[str]:
    # Sharing even one granule can expose stale contents. Conservatively
    # connect reuse in both directions until there is checked wipe evidence.
    edges: dict[str, set[str]] = defaultdict(set)
    for transfer in transfers:
        edges[transfer.source].add(transfer.destination)
    for name, copy in copies.items():
        start, end = _granules(copy)
        for other, peer in copies.items():
            if other == name:
                continue
            left, right = _granules(peer)
            if start < right and left < end:
                _require(copy.site.role not in {"frame", "line"}, f"{name}: shared pixel storage")
                edges[name].add(other)
    private = {name for name, copy in copies.items() if copy.site.role in _PRIVATE}
    pending = list(private)
    while pending:
        for successor in edges[pending.pop()] - private:
            private.add(successor)
            pending.append(successor)
    return private


def _display(inventory: Inventory, graph: Observation, copies: dict[str, Extent]) -> str:
    roles = {name: c.site.role for name, c in copies.items()}
    for role in ("document", "media", "frame", "line"):
        _require(list(roles.values()).count(role) == 1, f"expected one {role}")
    _require("saved" in roles.values(), "missing saved state")
    _require(len(graph.scans) == 1, "expected only the authorized scan")
    for scan in (inventory.authorized, graph.scans[0]):
        _require(_identity(scan.source, scan.projection, scan.display, scan.session, scan.observer)
                 and _number(scan.start) and _number(scan.end) and scan.start < scan.end,
                 "invalid scan")
    scan = inventory.authorized
    _require(graph.scans[0] == scan and roles.get(scan.source) == "line", "unauthorized scan")
    frame = next(name for name, role in roles.items() if role == "frame")
    line = scan.source
    _require(copies[frame].size == copies[line].size, "incomplete raster")
    for t in (*inventory.transfers, *graph.transfers):
        _require(_identity(t.source, t.destination, t.kind) and t.kind in _TRANSFERS and _number(t.tick)
                 and type(t.projection) is str
                 and t.source in copies and t.destination in copies and t.source != t.destination,
                 "invalid transfer")
    _require(len(set(graph.transfers)) == len(graph.transfers) == len(inventory.transfers)
             and set(graph.transfers) == set(inventory.transfers), "transfer inventory differs")
    saved: dict[str, int] = {}
    projections = []
    fills = []
    for t in graph.transfers:
        if t.kind == "save":
            _require(roles[t.source] in {"document", "media"} and roles[t.destination] == "saved"
                     and t.destination not in saved,
                     "wrong saved-state route")
            saved[t.destination] = t.tick
        if t.kind == "project":
            _require(t.destination == frame and t.projection == scan.projection
                     and roles[t.source] in {"document", "media"}, "wrong projection")
            projections.append(t)
        elif t.kind == "line":
            _require(t.source == frame and t.destination == line and t.projection == scan.projection,
                     "wrong display route")
            fills.append(t)
        else:
            _require(t.projection == "" and {frame, line}.isdisjoint((t.source, t.destination)),
                     "unintended pixel path")
    _require(saved.keys() == {name for name, role in roles.items() if role == "saved"}, "missing save route")
    buffers = {b.id: b for b in inventory.instance.buffers}
    for t in graph.transfers:
        if t.kind == "restore":
            _require(t.source in saved and saved[t.source] < t.tick
                     and _live(buffers[t.source], saved[t.source], t.tick + 1), "broken saved-state lifetime")
    _require(len(projections) == 2 and {roles[t.source] for t in projections} == {"document", "media"}
             and len(fills) == 1 and projections[0].tick == projections[1].tick
             and projections[0].tick < fills[0].tick < scan.start, "incomplete or late pixel path")
    return frame


def _account(inventory: Inventory, graph: Observation, frame: str) -> tuple[int, int, int]:
    buffers = {b.id: b for b in inventory.instance.buffers}
    scan = inventory.authorized
    _require(_number(inventory.deadline, 1) and _number(inventory.bytes_per_tick, 1), "invalid budget")
    deltas: dict[int, int] = defaultdict(int)
    for t in graph.transfers:
        src, dst = buffers[t.source], buffers[t.destination]
        _require(_live(src, t.tick, t.tick + 1) and _live(dst, t.tick, t.tick + 1),
                 "transfer outside lifetime")
        charge = src.size + dst.size
        deltas[t.tick] += charge
        deltas[t.tick + 1] -= charge
    project = next(t.tick for t in graph.transfers if t.kind == "project")
    fill = next(t.tick for t in graph.transfers if t.kind == "line")
    _require(_live(buffers[frame], project, fill + 1) and _live(buffers[scan.source], fill, scan.end),
             "broken pixel lifetime")
    deltas[scan.start] += buffers[scan.source].size
    deltas[scan.end] -= buffers[scan.source].size
    _require(max(deltas) <= inventory.deadline, "workload misses deadline")
    peak = rate = total = last = 0
    for tick, change in sorted(deltas.items()):
        total += (tick - last) * rate
        rate += change
        peak = max(peak, rate)
        last = tick
    _require(peak <= inventory.bytes_per_tick, "peak transfer bandwidth")
    return total, peak, last


def check(root: Path, inventory: Inventory, placement: planner.Placement, graph: Observation) -> Trial:
    """Check the complete declared graph. Refusal raises ValueError before a trial is returned."""
    raw = (root / socmap.COMPOSITION).read_bytes()
    _require(receipts.digest_bytes(raw) == inventory.configuration_sha256, "configuration identity")
    _, _, regions = socmap.composition(raw)
    copies, bulk = _layout(inventory, placement, graph, regions)
    frame = _display(inventory, graph, copies)
    protected = _closure(copies, graph.transfers)
    _require(not protected & bulk, "protected copy reaches refreshed bulk")
    _require(not any(copies[key].site.role in _EXPOSED for key in protected), "unintended readout")
    reserved = end = 0
    for lo, hi in sorted(_granules(copies[key]) for key in protected):
        reserved += max(0, hi - max(lo, end))
        end = max(end, hi)
    total, peak, finish = _account(inventory, graph, frame)
    inputs = json.dumps([asdict(inventory), placement, asdict(graph)],
                        sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return Trial(receipts.digest_bytes(inputs), tuple(sorted(protected)), reserved, total, peak, finish)
