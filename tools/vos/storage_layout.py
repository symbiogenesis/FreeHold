# SPDX-License-Identifier: Apache-2.0
"""Finite payload and typed-entry accounting for a matched extent patch stream.

The storage model treats each mapping publication as one atomic event. A seal
counts work on an independently authenticated segment. No crypto, tree, media
or target timing behavior is inferred.
"""

import re
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, TypedDict

from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

HEADER_PATHS = ("components/storage/include/vos_storage_publish.h",
                "components/storage/include/vos_typed_entry.h")
SEGMENTS = 8
type Slots = tuple[int, ...]
type Patch = tuple[int, bytes]


@dataclass(frozen=True)
class Geometry:
    extent_bytes: int
    key_bytes: int
    descriptor_bytes: int

    def __post_init__(self) -> None:
        if (not SEGMENTS * 4 <= self.extent_bytes <= 1 << 20 or self.extent_bytes % SEGMENTS
                or self.key_bytes <= 0 or self.descriptor_bytes <= 0):
            raise ValueError("unsupported geometry for equal segments and distinct patch boundaries")

    @property
    def entry_bytes(self) -> int:
        return self.key_bytes + self.descriptor_bytes


def geometry(publication: str, entry: str) -> Geometry:
    """Accept the owners' direct unsigned literals and exact entry composition."""
    def declaration(text: str, name: str) -> str:
        lines = [line.strip() for line in text.splitlines() if line.strip().startswith(name)]
        if len(lines) != 1:
            raise ValueError(f"missing or ambiguous typed declaration for {name}")
        field, separator, value = lines[0].partition("=")
        if field.strip() != name or not separator:
            raise ValueError(f"invalid typed declaration for {name}")
        return value.removesuffix(",").strip()

    def width(text: str, name: str) -> int:
        literal = declaration(text, name)
        if not re.fullmatch(r"[1-9][0-9]{0,8}u", literal):
            raise ValueError(f"unsupported width for {name}")
        return int(literal[:-1])

    key = "VOS_STORAGE_TYPED_KEY_BYTES"
    descriptor = "VOS_STORAGE_EXTENT_BYTES"
    if declaration(entry, "VOS_STORAGE_TYPED_ENTRY_BYTES").split() != [key, "+", descriptor]:
        raise ValueError("typed leaf entry has a different composition")
    return Geometry(width(publication, "VOS_STORAGE_TYPED_MAX_EXTENT_BYTES"),
                    width(entry, key), width(entry, descriptor))


class Pool:
    """Equal-size physical slots. Reservations survive an interrupted erase."""

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("invalid payload capacity")
        self.slots = set(range(capacity))
        self.free = self.slots.copy()
        self.reserved: set[int] = set()
        self.erasing: set[int] = set()
        self.peak = 0

    def reserve(self, count: int) -> Slots:
        if not 0 < count <= len(self.free):
            raise ValueError("payload reservation exceeds capacity")
        result = tuple(sorted(self.free)[:count])
        if self.reserved.intersection(result):
            raise ValueError("free hint overlaps a reserved payload")
        self.free.difference_update(result)
        self.reserved.update(result)
        return result

    def begin_erase(self, retired: Slots) -> None:
        if not retired or self.erasing or not self.reserved.issuperset(retired):
            raise ValueError("invalid retirement")
        self.erasing.update(retired)

    def finish_erase(self) -> None:
        if not self.erasing:
            raise ValueError("missing reclamation barrier")
        self.reserved.difference_update(self.erasing)
        self.free.update(self.erasing)
        self.erasing.clear()

    def restart(self) -> None:
        self.erasing.clear()
        self.free = self.slots - self.reserved

    def audit(self, *references: Slots, retired: Slots = ()) -> int:
        """Compare allocator state with independent roots, reservations and holds."""
        active = {slot for group in references for slot in group}
        if active.intersection(retired) or not self.erasing.issubset(retired):
            raise AssertionError("premature reclamation of protected payload")
        occupied = active.union(retired)
        if (occupied != self.reserved or not occupied <= self.slots
                or self.free != self.slots - occupied):
            raise AssertionError("allocator disagrees with physical reachability")
        self.peak = max(self.peak, len(occupied))
        return len(occupied)


def retirement_checks(count: int) -> dict[str, int]:
    """Compare exact fit and one slot short, including reset during reclamation."""
    short = Pool(2 * count - 1)
    old = short.reserve(count)
    short.audit(old)
    try:
        short.reserve(count)
    except ValueError:
        short.audit(old)
    else:
        raise AssertionError("admitted a partial payload reservation")

    pool = Pool(2 * count)
    current = snapshot = pool.reserve(count)
    pool.audit(current, snapshot)
    staged = pool.reserve(count)
    pool.audit(current, snapshot, staged)
    # A torn, uncommitted allocation remains quarantined across reset even
    # when a stale free-space hint advertises every slot.
    pool.free.update(pool.slots)
    pool.restart()
    abandoned = staged
    pool.audit(current, snapshot, abandoned)
    reader = current
    pool.audit(current, snapshot, reader, abandoned)
    pool.audit(snapshot, reader, abandoned)  # deletion
    pool.audit(reader, abandoned)  # snapshot release
    pending = reader
    pool.audit(abandoned, retired=pending)  # last read finished
    pool.begin_erase(pending)
    pool.audit(abandoned, retired=pending)
    pool.restart()
    pool.audit(abandoned, retired=pending)
    try:
        pool.finish_erase()
    except ValueError:
        pool.audit(abandoned, retired=pending)
    else:
        raise AssertionError("restart retained an interrupted erasure barrier")
    pool.begin_erase(pending)
    pool.audit(abandoned, retired=pending)
    pool.finish_erase()
    pool.audit(abandoned)
    reused = pool.reserve(count)
    pool.audit(reused, abandoned)
    if reused != pending:
        raise AssertionError("unexpected reuse of quarantined payload")
    pool.begin_erase(abandoned)
    pool.audit(reused, retired=abandoned)
    pool.finish_erase()
    pool.audit(reused)
    return {"capacity_slots": len(pool.slots), "peak_slots": pool.peak,
            "quarantined_slots": len(abandoned), "reused_slots": len(reused)}


def patches(size: int) -> tuple[Patch, ...]:
    edge = size // SEGMENTS
    return ((1, b"\x01\x02"), (edge - 1, b"\x03"), (edge, b"\x04"),
            (edge - 1, b"\x05\x06"), (edge - 1, b"\x07\x08"),
            (size - 1, b"\x09"), (0, bytes(10 + i % 241 for i in range(size))))


def replace_bytes(previous: bytes, start: int, patch: Patch) -> bytes:
    offset, data = patch
    lo = max(start, offset)
    hi = min(start + len(previous), offset + len(data))
    return previous[:lo - start] + data[lo - offset:hi - offset] + previous[hi - start:]


class Measurement(TypedDict):
    segment_bytes: int
    entry_bytes_per_root: int
    payload_capacity_bytes: int
    peak_payload_bytes: int
    totals: dict[str, int]
    steps: list[dict[str, int]]
    retirement: dict[str, int]


def measure(layout: Geometry, count: int, stream: tuple[Patch, ...]) -> Measurement:
    size = layout.extent_bytes
    if count not in (1, SEGMENTS) or not stream:
        raise ValueError("empty stream or unsupported segment count")
    unit = size // count
    pool = Pool(3 * count)
    initial = bytes(size)
    reference = bytearray(initial)
    current = snapshot = pool.reserve(count)
    payload = {slot: initial[i * unit:(i + 1) * unit] for i, slot in enumerate(current)}
    pool.audit(current, snapshot)
    steps: list[dict[str, int]] = []
    for offset, data in stream:
        end = offset + len(data)
        if not data or offset < 0 or end > size:
            raise ValueError("patch outside extent")
        touched = range(offset // unit, (end - 1) // unit + 1)
        staged = pool.reserve(len(touched))
        occupied = pool.audit(current, snapshot, staged)
        candidate = list(current)
        for index, slot in zip(touched, staged, strict=True):
            payload[slot] = replace_bytes(payload[current[index]], index * unit, (offset, data))
            candidate[index] = slot
        changed = sum(a != b for a, b in zip(reference[offset:end], data, strict=True))
        reference[offset:end] = data
        if (b"".join(payload[s] for s in candidate) != reference
                or b"".join(payload[s] for s in snapshot) != initial):
            raise AssertionError("incomplete patch replay or changed retained snapshot")
        retired = tuple(s for s in current if s not in candidate and s not in snapshot)
        current = tuple(candidate)
        pool.audit(current, snapshot, retired=retired)
        if retired:
            pool.begin_erase(retired)
            pool.audit(current, snapshot, retired=retired)
            for slot in retired:
                del payload[slot]
            pool.finish_erase()
        pool.audit(current, snapshot)
        steps.append({"offset": offset, "patch_bytes": len(data), "changed_bytes": changed,
                      "reseal_bytes": len(staged) * unit, "seals": len(staged),
                      "updated_entry_bytes": len(staged) * layout.entry_bytes,
                      "peak_payload_bytes": occupied * unit})
    return {"segment_bytes": unit, "entry_bytes_per_root": count * layout.entry_bytes,
            "payload_capacity_bytes": len(pool.slots) * unit, "peak_payload_bytes": pool.peak * unit,
            "totals": {field: sum(step[field] for step in steps)
                       for field in ("changed_bytes", "reseal_bytes", "seals", "updated_entry_bytes")},
            "steps": steps, "retirement": retirement_checks(count)}


def experiment(root: Path) -> dict[str, object]:
    inputs = {name: (root / name).read_bytes() for name in HEADER_PATHS}
    layout = geometry(inputs[HEADER_PATHS[0]].decode(), inputs[HEADER_PATHS[1]].decode())
    stream = patches(layout.extent_bytes)
    return {"scope": "synthetic payload slots and raw typed entries",
            "geometry": asdict(layout),
            "inputs_sha256": {name: digest_bytes(data) for name, data in inputs.items()},
            "measurements": [measure(layout, count, stream) for count in (1, SEGMENTS)]}
