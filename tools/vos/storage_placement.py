# SPDX-License-Identifier: Apache-2.0
"""Finite [parity placement comparison](../../docs/implementation/storage-recovery-policy.md#repair-placement-and-stale-repairs).

Each stripe names the dies holding parity, data A and data B, in that order.
Count one read from each remaining fragment to reconstruct a missing fragment.
"""

from collections import Counter
from dataclasses import asdict, dataclass
from itertools import combinations

DIES = 7
type Table = tuple[tuple[int, ...], ...]


class UnrecoverableLoss(ValueError):
    """A declared failure destroys more fragments than parity can replace."""


@dataclass(frozen=True)
class Placement:
    stripes: Table
    reads_by_failed_die: tuple[tuple[int, ...], ...]
    peak_survivor_reads: int


def cyclic(a: int, b: int) -> Table:
    return tuple((i, (i + a) % DIES, (i + b) % DIES) for i in range(DIES))


def _repair_reads(stripes: Table, failed: frozenset[int]) -> tuple[int, ...]:
    reads = [0] * DIES
    for stripe in stripes:
        lost = failed.intersection(stripe)
        if len(lost) > 1:
            raise UnrecoverableLoss("loss exceeds single parity")
        if lost:
            for die in stripe:
                if die not in failed:
                    reads[die] += 1
    return tuple(reads)


def qualify(stripes: Table, *, shared_losses: tuple[frozenset[int], ...] = ()) -> Placement:
    """Check a supplied table without depending on how it was constructed."""
    dies = set(range(DIES))
    if len(stripes) != DIES:
        raise ValueError("incomplete or oversized stripe table")
    for stripe in stripes:
        if (len(stripe) != 3 or len(set(stripe)) != 3
                or any(type(die) is not int or die not in dies for die in stripe)):
            raise ValueError("missing, aliased or invalid parity/data fragment")
    parity = Counter(stripe[0] for stripe in stripes)
    data = Counter(die for stripe in stripes for die in stripe[1:])
    if any(parity[i] != 1 or data[i] != 2 for i in dies):
        raise ValueError("unequal parity or data load")

    for loss in shared_losses:
        if not loss or any(type(die) is not int or die not in dies for die in loss):
            raise ValueError("invalid shared failure domain")
        _repair_reads(stripes, loss)

    rows = tuple(_repair_reads(stripes, frozenset({i})) for i in range(DIES))
    # Each unordered pair contributes one read in each direction across the losses.
    pairs = Counter(pair for stripe in stripes for pair in combinations(sorted(stripe), 2))
    for failed, row in enumerate(rows):
        expected = tuple(pairs[min(failed, i), max(failed, i)] for i in range(DIES))
        if row != expected:
            raise AssertionError("reconstruction reads disagree with pair incidence")
    return Placement(stripes, rows, max(map(max, rows)))


def experiment() -> dict[str, object]:
    """Minimize worst single-die load among cyclic triples with fixed parity rotation."""
    baseline = qualify(cyclic(1, 2))
    candidates = (qualify(cyclic(a, b)) for a, b in combinations(range(1, DIES), 2))
    best = min(candidates, key=lambda p: (p.peak_survivor_reads, p.stripes))
    if (best.peak_survivor_reads >= baseline.peak_survivor_reads
            or any(row[i] != int(i != failed) for failed, row in enumerate(best.reads_by_failed_die)
                   for i in range(DIES))):
        raise AssertionError("expected a balanced design with lower peak recovery load")
    channel = frozenset({0, 1})
    try:
        qualify(best.stripes, shared_losses=(channel,))
    except UnrecoverableLoss:
        rejected = sorted(channel)
    else:
        raise AssertionError("shared-channel loss incorrectly qualified")
    return {"scope": "synthetic-single-die-repair", "stripe_order": ("parity", "data_a", "data_b"),
            "dies": DIES, "consecutive": asdict(baseline), "balanced": asdict(best),
            "rejected_shared_loss": rejected}
