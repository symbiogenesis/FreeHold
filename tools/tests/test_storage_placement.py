# SPDX-License-Identifier: Apache-2.0
"""Placement witnesses and fault controls with fixed, independently selected stripe tables."""

from dataclasses import asdict
from itertools import combinations
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import storage_placement as sp

# Seven lines of the Fano plane with one parity role per point.
BALANCED: sp.Table = ((0, 1, 3), (1, 2, 4), (2, 3, 5), (3, 4, 6),
                      (4, 5, 0), (5, 6, 1), (6, 0, 2))


def _reconstruction() -> None:
    balanced = sp.qualify(BALANCED)
    consecutive = sp.qualify(sp.cyclic(1, 2))
    ensure(consecutive.reads_by_failed_die[0] == (0, 2, 1, 0, 0, 1, 2),
           "adjacent survivors must each supply two reads")
    for before, after in zip(consecutive.reads_by_failed_die, balanced.reads_by_failed_die,
                             strict=True):
        ensure(sum(before) == sum(after) == 6, "both placements must rebuild three fragments")
    ensure(balanced.peak_survivor_reads == 1 and consecutive.peak_survivor_reads == 2,
           "peak recovery demand must distinguish placements with equal totals")
    result = sp.experiment()
    ensure(result["balanced"] == asdict(balanced), "search must reproduce the chosen layout")
    ensure(result["rejected_shared_loss"] == [0, 1], "missing shared-domain control")


def _refusals() -> None:
    for table in (BALANCED[1:], (*BALANCED, BALANCED[0]),
                  ((0, 1), *BALANCED[1:]), ((0, 1, 1), *BALANCED[1:]),
                  ((0, 1, 7), *BALANCED[1:]), ((1, 0, 3), *BALANCED[1:]),
                  ((0, 1, 2), *BALANCED[1:])):
        try:
            sp.qualify(table)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid or mismatched placement {table}")
    for a, b in combinations(range(7), 2):
        try:
            sp.qualify(BALANCED, shared_losses=(frozenset({a, b}),))
        except sp.UnrecoverableLossError:
            continue
        raise AssertionError("a pair shares one stripe and its simultaneous loss must fail")
    # In the consecutive design these dies never share a stripe.
    sp.qualify(sp.cyclic(1, 2), shared_losses=(frozenset({0, 3}),))


def _shared_channel() -> None:
    channel = frozenset({0, 1})
    selected = sp.select((channel,))
    ensure(all(len(channel.intersection(stripe)) <= 1 for stripe in selected.stripes),
           "ranking must first exclude stripes with two dies on one channel")
    reads, = selected.reads_by_shared_loss
    ensure(reads[:2] == (0, 0) and sum(reads) == 12 and max(reads) == selected.peak_survivor_reads,
           "rebuild both failed dies and include the shared failure when ranking")
    try:
        sp.select(tuple(frozenset(pair) for pair in combinations(range(7), 2)))
    except sp.UnrecoverableLossError:
        return
    raise AssertionError("cannot tolerate every pair loss with one parity per stripe")


def _miscount() -> None:
    with patch.object(sp, "_repair_reads", return_value=(0,) * 7):
        try:
            sp.qualify(BALANCED)
        except AssertionError as error:
            ensure("pair incidence" in str(error), "the independent incidence check must fire")
            return
    raise AssertionError("lost survivor reads escaped the comparison")


def cases() -> list[Case]:
    return [Case("matched-placement", _reconstruction), Case("invalid-placement-and-loss", _refusals),
            Case("shared-channel-placement", _shared_channel), Case("missing-repair-reads", _miscount)]
