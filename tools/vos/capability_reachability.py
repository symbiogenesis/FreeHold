# SPDX-License-Identifier: Apache-2.0
"""Compare a bounded synthetic snapshot with independent composition expectations.

The [Q49b snapshot contract](../../docs/assurance/proof-reuse/hardware.md#capability-reachability-from-a-development-snapshot)
owns the population and interpretation. This reader consumes decoded values,
not compressed capabilities or the architectural state of a running system.
The composition fixes the complete root roster, readable RAM, opaque MMIO,
and allowed interval rights (v1 direct access, v2 all effective permissions
on unsealed ranges). The snapshot binds its exact bytes and carries one
decoded value per root and RAM granule, including cleared tags. Revocation
entries use aligned loaded-base addresses and explicitly state even clear bits.
The version 2 roster also checks exact slots before traversal can collapse aliases.
The optional handoff projects resident and filtered-restore roots to Q22a's
observer and checks in-flight device extents independently of open windows.
"""

import json
from collections import deque
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import pairwise
from typing import TYPE_CHECKING, cast

from vos import revocation
from vos.jsonutil import unique_object

if TYPE_CHECKING:
    from collections.abc import Callable

    from vos.jsonc import Json


MAX_GRANULES = 64
MAX_ROOTS = 8
MAX_PRINCIPALS = 8
GRANULE = revocation.GRANULE
ACCESS = frozenset({"read", "write", "execute"})
STORES = frozenset({"write", "store-capability", "store-local-capability"})
PERMISSIONS = ACCESS | STORES | {
    "global", "load-capability", "load-global", "load-mutable",
    "seal", "unseal", "access-system-registers",
}

type Span = tuple[int, int]
type Path = tuple[str | int, ...]


@dataclass(frozen=True)
class Capability:
    bounds: Span
    cursor: int
    tag: bool
    permissions: tuple[str, ...]
    seal_state: str


@dataclass(frozen=True)
class Reachable:
    capability: Capability
    path: Path


@dataclass(frozen=True)
class Interval:
    bounds: Span
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class Excess:
    bounds: Span
    permission: str
    path: Path


@dataclass(frozen=True)
class Comparison:
    principal: str
    composition_sha256: str
    snapshot_sha256: str
    facts: str
    root_roster: tuple[str, ...]
    reachable: tuple[Reachable, ...]
    observed: tuple[Interval, ...]
    excess: tuple[Excess, ...]
    sentries: tuple[Reachable, ...]
    opaque_device_intervals: tuple[Span, ...]
    surviving_holders: tuple[str, ...] | None


@dataclass(frozen=True)
class SlotMismatch:
    principal: str | None
    slot: str | int
    expected: Capability | None
    observed: Capability | None


@dataclass(frozen=True)
class SlotCheck:
    granules: tuple[int, ...]
    mismatches: tuple[SlotMismatch, ...]


@dataclass(frozen=True)
class StopIdentity:
    composition_sha256: str
    snapshot_sha256: str
    root_rosters: dict[str, tuple[str, ...]]
    opaque_device_intervals: tuple[Span, ...]
    surviving_holders: tuple[str, ...] | None
    slots: SlotCheck | None


@dataclass(frozen=True)
class Witness:
    path: Path
    excess: bool


@dataclass(frozen=True)
class Holding:
    principal: str
    permission: str
    change: str
    before: Witness | None
    after: Witness | None


@dataclass(frozen=True)
class RangeInterval:
    bounds: Span
    holdings: tuple[Holding, ...]


@dataclass(frozen=True)
class RangeReport:
    facts: str
    bounds: Span
    checked_permissions: tuple[str, ...]
    before: StopIdentity
    after: StopIdentity | None
    intervals: tuple[RangeInterval, ...]

    @property
    def excess(self) -> bool:
        return any(witness.excess for row in self.intervals for held in row.holdings
                   for witness in (held.before, held.after) if witness is not None)


def _object(value: Json, keys: set[str]) -> dict[str, Json]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise ValueError(f"expected exactly these fields: {', '.join(sorted(keys))}")
    return value


def _array(value: Json, limit: int, label: str) -> list[Json]:
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{label} must contain at most {limit} entries")
    return value


def _integer(value: Json, minimum: int, maximum: int, label: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} outside [{minimum}, {maximum}]")
    return value


def _bool(value: Json, label: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{label} must be boolean")
    return value


def _name(value: Json) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError("expected a nonempty name without surrounding whitespace")
    return value


def _permissions(value: Json, vocabulary: frozenset[str]) -> tuple[str, ...]:
    names = tuple(_name(item) for item in _array(value, len(vocabulary), "permissions"))
    if len(set(names)) != len(names) or not set(names) <= vocabulary:
        raise ValueError("unknown or duplicate permission")
    return tuple(sorted(names))


def _span(value: Json, address_limit: int, *, empty: bool = False) -> Span:
    pair = _array(value, 2, "interval")
    if len(pair) != 2:
        raise ValueError("interval must contain both endpoints")
    start = _integer(pair[0], 0, address_limit, "interval start")
    stop = _integer(pair[1], start + int(not empty), address_limit, "interval end")
    return start, stop


def _capability(value: Json, address_limit: int) -> Capability:
    obj = _object(value, {"bounds", "cursor", "tag", "permissions", "seal_state"})
    state = _name(obj["seal_state"])
    if state not in {"unsealed", "sealed", "sentry"}:
        raise ValueError("unknown seal state")
    return Capability(_span(obj["bounds"], address_limit, empty=True),
                      _integer(obj["cursor"], 0, address_limit - 1, "cursor"),
                      _bool(obj["tag"], "capability tag"),
                      _permissions(obj["permissions"], PERMISSIONS), state)


def _align_up(address: int) -> int:
    return ((address + GRANULE - 1) // GRANULE) * GRANULE


def _granule_count(bounds: Span) -> int:
    return max(0, (bounds[1] - _align_up(bounds[0])) // GRANULE)


def _intersection(left: Span, right: Span) -> Span:
    return max(left[0], right[0]), min(left[1], right[1])


@dataclass(frozen=True)
class Memory:
    cells: dict[int, Capability]
    device: tuple[Span, ...]
    bits: dict[int, bool]

    def revoked(self, cap: Capability) -> bool:
        address = (cap.bounds[0] // GRANULE) * GRANULE
        if address not in self.bits:
            raise ValueError(f"missing revocation value for base granule {address:#x}")
        return self.bits[address]

    def edges(self, parent: Capability) -> dict[int, Capability]:
        permissions = set(parent.permissions)
        if parent.seal_state != "unsealed" or not {"read", "load-capability"} <= permissions:
            return {}
        low, high = parent.bounds
        addresses = [address for address in self.cells if low <= address <= high - GRANULE]
        opaque = sum(_granule_count(_intersection(parent.bounds, interval))
                     for interval in self.device)
        if len(addresses) + opaque != _granule_count(parent.bounds):
            raise ValueError(f"missing readable granule within [{low:#x}, {high:#x})")
        remove = set()
        if "load-global" not in permissions:
            remove.add("global")
        if "load-mutable" not in permissions:
            remove.update(STORES)
        children = {}
        for address in sorted(addresses):
            cap = self.cells[address]
            if cap.tag and not self.revoked(cap):
                effective = tuple(sorted(set(cap.permissions) - remove))
                children[address] = replace(cap, permissions=effective)
        return children


def _address_map[T](value: Json, address_limit: int, label: str,
                    read: Callable[[Json], T], *, max_entries: int = MAX_GRANULES) -> dict[int, T]:
    entries: dict[int, T] = {}
    for item in _array(value, max_entries, label):
        row = _object(item, {"address", "value"})
        address = _integer(row["address"], 0, address_limit - GRANULE, label)
        if address % GRANULE or address in entries:
            raise ValueError(f"unaligned or duplicate {label} address {address:#x}")
        entries[address] = read(row["value"])
    return entries


def _memory(plan: dict[str, Json], snap: dict[str, Json], limit: int) -> Memory:
    ram = tuple(_span(item, limit) for item in _array(plan["ram"], MAX_GRANULES, "RAM ranges"))
    device = tuple(_span(item, limit) for item in _array(plan["device"], MAX_GRANULES, "device ranges"))
    extents = sorted((*ram, *device))
    if (any(start % GRANULE or stop % GRANULE for start, stop in extents)
            or any(left[1] > right[0] for left, right in pairwise(extents))):
        raise ValueError("RAM and device ranges must be aligned and disjoint")
    if sum(_granule_count(span) for span in ram) > MAX_GRANULES:
        raise ValueError(f"readable RAM exceeds {MAX_GRANULES} granules")
    cells = _address_map(snap["granules"], limit, "captured granule",
                         lambda value: _capability(value, limit))
    expected = {address for start, stop in ram for address in range(start, stop, GRANULE)}
    if cells.keys() != expected:
        raise ValueError("captured granules differ from declared readable RAM")
    bits = _address_map(snap["revoked"], limit, "revocation bit",
                        lambda value: _bool(value, "revocation bit"), max_entries=2 * MAX_GRANULES)
    return Memory(cells, device, bits)


def _walk(roots: dict[str, Capability], memory: Memory) -> tuple[Reachable, ...]:
    paths: dict[Capability, Path] = {}
    frontier: deque[Capability] = deque()
    for name in sorted(roots):
        cap = roots[name]
        if cap.tag and cap not in paths:
            paths[cap] = (name,)
            frontier.append(cap)

    edges: dict[Capability, dict[int, Capability]] = {}
    while frontier:
        parent = frontier.popleft()
        children = memory.edges(parent)
        edges[parent] = children
        for address, child in children.items():
            if child not in paths:
                paths[child] = (*paths[parent], address)
                frontier.append(child)

    # Each granule yields at most four permission readings under the two
    # independent load-transitivity masks.
    if (len(paths) > len(roots) + 4 * len(memory.cells) or edges.keys() != paths.keys()
            or any(root.tag and root not in paths for root in roots.values())
            or any(child not in paths for children in edges.values() for child in children.values())):
        raise RuntimeError("reachability did not reach its bounded fixed point")
    for cap, (name, *steps) in paths.items():
        reached = roots[cast("str", name)]
        for address in steps:
            reached = edges[reached][cast("int", address)]
        if reached != cap:
            raise RuntimeError("retained witness does not follow the load edges")
    return tuple(Reachable(cap, path) for cap, path in paths.items())


@dataclass(frozen=True)
class _Authority:
    reachable: tuple[Reachable, ...]
    allowed: tuple[Interval, ...]
    rights: frozenset[str]

    def endpoints(self) -> set[int]:
        return ({point for row in self.allowed for point in row.bounds}
                | {point for row in self.reachable if row.capability.seal_state == "unsealed"
                   and self.rights.intersection(row.capability.permissions) for point in row.capability.bounds})

    def witnesses(self, bounds: Span) -> dict[str, Witness]:
        low, high = bounds
        permitted = {perm for row in self.allowed if row.bounds[0] <= low < high <= row.bounds[1]
                     for perm in row.permissions}
        result: dict[str, Witness] = {}
        # Breadth-first traversal makes the first witness shortest, including
        # for allowed rights whose paths the forward comparison omits.
        for row in self.reachable:
            cap = row.capability
            if cap.seal_state == "unsealed" and cap.bounds[0] <= low < high <= cap.bounds[1]:
                for permission in self.rights.intersection(cap.permissions):
                    result.setdefault(permission, Witness(row.path, permission not in permitted))
        return result


def _authority(reachable: tuple[Reachable, ...], allowed: tuple[Interval, ...], *,
               rights: frozenset[str] = ACCESS) -> tuple[tuple[Interval, ...], tuple[Excess, ...]]:
    subject = _Authority(reachable, allowed, rights)
    observed = []
    excess = []
    for bounds in pairwise(sorted(subject.endpoints())):
        witnesses = subject.witnesses(bounds)
        if witnesses:
            observed.append(Interval(bounds, tuple(sorted(witnesses))))
            excess.extend(Excess(bounds, p, w.path) for p, w in sorted(witnesses.items()) if w.excess)
    return tuple(observed), tuple(excess)


def _overlaps(left: Span, right: Span) -> bool:
    low, high = _intersection(left, right)
    return low < high


def _handoff(expected: Json, actual: Json, limit: int, memory: Memory) -> tuple[str, ...] | None:
    if expected is None and actual is None:
        return None
    plan = _object(expected, {"retired", "holders"})
    retired = _span(plan["retired"], limit)
    roster = plan["holders"]
    observed = actual
    if (not isinstance(roster, dict) or not roster or len(roster) > MAX_GRANULES
            or not isinstance(observed, dict) or roster.keys() != observed.keys()):
        raise ValueError("incomplete handoff holder roster")
    holders = []
    device = []
    marked = frozenset((0, address // GRANULE) for address, revoked in memory.bits.items() if revoked)
    for name, kind in sorted(roster.items()):
        _name(name)
        if kind == "device":
            row = _object(observed[name], {"authority", "in_flight"})
            authority = None if row["authority"] is None else _capability(row["authority"], limit)
            transfer = None if row["in_flight"] is None else _span(row["in_flight"], limit)
            if ((authority is not None and authority.tag and _overlaps(retired, authority.bounds))
                    or (transfer is not None and _overlaps(retired, transfer))):
                device.append(name)
        elif kind == "live" or kind == "saved":
            place: revocation.Place = "saved" if kind == "saved" else "live"
            fields = {"authority", "filtered_restore"} if place == "saved" else {"authority"}
            row = _object(observed[name], fields)
            authority = _capability(row["authority"], limit)
            affected = _overlaps(retired, authority.bounds)
            filtered = place == "saved" and _bool(row["filtered_restore"], "filtered restore")
            if authority.tag and filtered and affected:
                memory.revoked(authority)
            cap = revocation.Capability(*authority.bounds, tag=authority.tag, retired=affected)
            holders.append(revocation.Holder(name, place, 0, cap, filtered_restore=filtered))
        else:
            raise ValueError("unknown handoff holder kind")
    return tuple(sorted((*revocation.exposed(revocation.State(tuple(holders), bits=marked)), *device)))


def _decode(data: bytes) -> Json:
    try:
        return cast("Json", json.loads(data.decode("utf-8"), object_pairs_hook=unique_object))
    except RecursionError as exc:
        raise ValueError("fixture JSON nesting exceeds the reader limit") from exc


def _subject(policy: Json, values: Json, limit: int,
             rights: frozenset[str]) -> tuple[dict[str, Capability], tuple[Interval, ...]]:
    row = _object(policy, {"roots", "allowed"})
    roster = tuple(_name(item) for item in _array(row["roots"], MAX_ROOTS, "root roster"))
    if (not roster or len(set(roster)) != len(roster)
            or not isinstance(values, dict) or values.keys() != set(roster)):
        raise ValueError("incomplete or duplicate root roster")
    roots = {name: _capability(value, limit) for name, value in values.items()}
    allowed = []
    for item in _array(row["allowed"], MAX_GRANULES, "allowed intervals"):
        rule = _object(item, {"bounds", "permissions"})
        allowed.append(Interval(_span(rule["bounds"], limit), _permissions(rule["permissions"], rights)))
    return roots, tuple(allowed)


def _check_slots(value: Json, roots: dict[str, dict[str, Capability]], memory: Memory,
                 limit: int) -> SlotCheck:
    """Compare each physical slot before load filtering, even if it was never read."""
    policy = _object(value, {"roots", "granules"})
    principals = _object(policy["roots"], set(roots))
    mismatches = []

    def expected(raw: Json) -> Capability | None:
        if raw is None:
            return None
        cap = _capability(raw, limit)
        if not cap.tag:
            raise ValueError("expected a tagged grant or null for a vacant slot")
        return cap

    def check(name: str | None, slot: str | int, grant: Capability | None, actual: Capability) -> None:
        observed = actual if actual.tag else None
        if observed != grant:
            mismatches.append(SlotMismatch(name, slot, grant, observed))

    for name, registers in roots.items():
        required = _object(principals[name], set(registers))
        for slot in sorted(registers):
            check(name, slot, expected(required[slot]), registers[slot])
    required_cells = _address_map(policy["granules"], limit, "expected slot", expected)
    if required_cells.keys() != memory.cells.keys():
        raise ValueError("slot expectations differ from declared readable RAM")
    addresses = tuple(sorted(required_cells))
    for address in addresses:
        check(None, address, required_cells[address], memory.cells[address])
    return SlotCheck(addresses, tuple(mismatches))


@dataclass(frozen=True)
class _Stop:
    identity: StopIdentity
    limit: int
    rights: frozenset[str]
    subjects: dict[str, _Authority]
    handoff: Json

    def check_coverage(self, other: _Stop) -> None:
        if self.subjects.keys() != other.subjects.keys():
            raise ValueError("principal rosters differ between stops")
        if self.limit != other.limit or self.rights != other.rights:
            raise ValueError("inconsistent address width or checked permissions between stops")
        first, second = self.identity, other.identity
        if first.slots is None and second.slots is None:
            return
        if (first.slots is None or second.slots is None or first.slots.granules != second.slots.granules
                or first.root_rosters != second.root_rosters or self.handoff != other.handoff
                or first.opaque_device_intervals != second.opaque_device_intervals):
            raise ValueError("slot or handoff coverage differs between stops")


def _stop(composition: bytes, snapshot: bytes, *, allow_roster: bool) -> _Stop:
    plan_fields = {"schema", "address_bits", "ram", "device", "handoff"}
    snap_fields = {"schema", "composition_sha256", "roots", "granules", "revoked", "handoff"}
    data = _decode(composition)
    roster = data.get("schema") if allow_roster and isinstance(data, dict) else None
    exact = roster == "q49b-synthetic-roster-v2"
    if exact or roster == "q49b-synthetic-roster-v1":
        if exact:
            plan_fields.add("slots")
        plan = _object(data, plan_fields | {"principals"})
        snap = _object(_decode(snapshot), snap_fields)
        if snap["schema"] != "q49b-synthetic-stop-v1":
            raise ValueError("unsupported synthetic Q49b stop schema")
        rights = PERMISSIONS
        policies = plan["principals"]
        captured = snap["roots"]
        if (not isinstance(policies, dict) or not 1 <= len(policies) <= MAX_PRINCIPALS
                or not isinstance(captured, dict) or captured.keys() != policies.keys()):
            raise ValueError("invalid or incomplete principal roster")
    else:
        plan = _object(data, plan_fields | {"principal", "roots", "allowed"})
        snap = _object(_decode(snapshot), snap_fields | {"principal"})
        if snap["schema"] != "q49b-synthetic-snapshot-v1":
            raise ValueError("unsupported synthetic Q49b snapshot schema")
        if plan["schema"] == "q49b-synthetic-composition-v1":
            rights = ACCESS
        elif plan["schema"] == "q49b-synthetic-composition-v2":
            rights = PERMISSIONS
        else:
            raise ValueError("unsupported synthetic Q49b composition schema")
        principal = _name(plan["principal"])
        if snap["principal"] != principal:
            raise ValueError("snapshot does not bind the supplied principal")
        policies = {principal: {"roots": plan["roots"], "allowed": plan["allowed"]}}
        captured = {principal: snap["roots"]}
    plan_hash = sha256(composition).hexdigest()
    if snap["composition_sha256"] != plan_hash:
        raise ValueError("snapshot does not bind the supplied composition")
    limit = 1 << _integer(plan["address_bits"], GRANULE.bit_length(), 64, "address bits")
    inputs = {_name(name): _subject(policies[name], captured[name], limit, rights)
              for name in sorted(policies)}
    # All principals see one decoded RAM, device map and revocation bitmap.
    memory = _memory(plan, snap, limit)
    surviving = _handoff(plan["handoff"], snap["handoff"], limit, memory)
    registers = {name: roots for name, (roots, _) in inputs.items()}
    slots = _check_slots(plan["slots"], registers, memory, limit) if exact else None
    rosters = {name: tuple(sorted(roots)) for name, roots in registers.items()}
    subjects = {name: _Authority(_walk(roots, memory), allowed, rights)
                for name, (roots, allowed) in inputs.items()}
    identity = StopIdentity(plan_hash, sha256(snapshot).hexdigest(), rosters,
                            tuple(sorted(memory.device)), surviving, slots)
    return _Stop(identity, limit, rights, subjects, plan["handoff"])


def compare(composition: bytes, snapshot: bytes) -> Comparison:
    """Refuse incomplete input before publishing any authority comparison."""
    stop = _stop(composition, snapshot, allow_roster=False)
    principal, subject = next(iter(stop.subjects.items()))
    observed, excess = _authority(subject.reachable, subject.allowed, rights=subject.rights)
    sentries = tuple(row for row in subject.reachable if row.capability.seal_state == "sentry"
                     and "execute" in row.capability.permissions)
    identity = stop.identity
    return Comparison(principal, identity.composition_sha256, identity.snapshot_sha256, "synthetic",
                      identity.root_rosters[principal], subject.reachable, observed, excess, sentries,
                      identity.opaque_device_intervals, identity.surviving_holders)


def _holdings(bounds: Span, before: _Stop, after: _Stop | None) -> tuple[Holding, ...]:
    rows = []
    for name, subject in before.subjects.items():
        previous = subject.witnesses(bounds)
        current = {} if after is None else after.subjects[name].witnesses(bounds)
        for permission in sorted(previous.keys() | current.keys()):
            if after is None:
                change = "held"
            elif permission not in previous:
                change = "gained"
            elif permission not in current:
                change = "lost"
            else:
                change = "retained"
            rows.append(Holding(name, permission, change, previous.get(permission), current.get(permission)))
    return tuple(rows)


def query_range(composition: bytes, snapshot: bytes, bounds: Span, *,
                after: tuple[bytes, bytes] | None = None) -> RangeReport:
    """Compare effective holdings on a common partition of one physical interval."""
    first = _stop(composition, snapshot, allow_roster=True)
    low, high = _span(list(bounds), first.limit)
    second = None if after is None else _stop(*after, allow_roster=True)
    if second is not None:
        first.check_coverage(second)
    endpoints = {low, high}
    for stop in (first, second):
        if stop is None:
            continue
        for subject in stop.subjects.values():
            endpoints.update(point for point in subject.endpoints() if low < point < high)
    intervals = tuple(RangeInterval(span, _holdings(span, first, second))
                      for span in pairwise(sorted(endpoints)))
    return RangeReport("synthetic", (low, high), tuple(sorted(first.rights)), first.identity,
                       None if second is None else second.identity, intervals)
