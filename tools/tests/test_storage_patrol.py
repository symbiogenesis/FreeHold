# SPDX-License-Identifier: Apache-2.0
"""Coverage, replacement and refusal controls for the finite patrol."""

from dataclasses import replace
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import storage_patrol as sp


def _deadline() -> None:
    count = len(sp.COPIES)
    for cut in sp.CUTS:
        for hot in range(count):
            expected = count + int(hot > 0) + int(cut != "checkpoint")
            ensure(sp.trial(count, cut, hot) == expected,
                   "last weak page must finish exactly at the independently computed bound")
    with patch.object(sp, "recover", side_effect=lambda mapping, saved, expected:
                      sp.Checkpoint(1, 1, 0, (None,) * len(mapping))):
        try:
            sp.trial(1, "checkpoint", 0)
        except AssertionError as error:
            ensure("visit bound" in str(error), "the missing tail must fail the deadline")
            return
    raise AssertionError("restarting at page zero lost no credit")


def _checkpoint_binding() -> None:
    medium = sp.Medium()
    saved = sp.Checkpoint(5, 2, 2, (None, medium.mapping[1], None, None))
    for invalid in (None, replace(saved, medium=6), replace(saved, round_id=1),
                    replace(saved, cursor=0), replace(saved, checked=tuple(medium.mapping)),
                    replace(saved, checked=saved.checked[:-1])):
        fresh = sp.recover(medium.mapping, invalid, saved)
        ensure(fresh.cursor == 0 and fresh.checked == (None,) * len(medium.mapping),
               "invalid checkpoint skipped work")
    for _ in range(2):
        source = medium.mapping[1]
        medium.publish(1, source, medium.stage(source))
    ensure(medium.mapping[1] == sp.Page(1, 2)
           and sp.recover(medium.mapping, saved, saved).checked[1] is None,
           "a reused physical address must lose credit for its previous allocation")


def _durability() -> None:
    for cut in ("rewrite", "mapping", "verified"):
        medium = sp.Medium()
        observed: set[sp.Page] = set()
        before = sp.Checkpoint(1, 1, 0, (None,) * len(medium.mapping))
        old = medium.mapping[0]
        ensure(sp.visit(medium, before, observed, cut) is None, "cut published early credit")
        current = medium.mapping[0]
        ensure((current != old) == (cut != "rewrite") and (current in observed) == (cut == "verified"),
               "durable copy, mapping switch and successful readback are distinct")
        observed.clear()
        after = sp.visit(medium, before, observed, None)
        ensure(after is not None and after.checked[0] == sp.Page(len(sp.COPIES), 1)
               and after.checked[0] in observed,
               "recheck must complete exactly one durable mapping change")
    for corrupt in (True, False):
        medium = sp.Medium()
        source = medium.mapping[-1]
        staged = medium.stage(source)
        if corrupt:
            medium.data[staged.address] = b"incorrect"
        else:
            medium.publish(len(sp.COPIES) - 1, source, staged)
        try:
            medium.publish(len(sp.COPIES) - 1, source, staged)
        except ValueError:
            continue
        raise AssertionError("published a corrupt replacement or stale mapping")


def _stale_readback() -> None:
    read = sp.Medium.read
    cached: set[sp.Page] = set()

    def skip_recheck(medium: sp.Medium, slot: int, observed: set[sp.Page]) -> bool:
        if medium.mapping[slot] in cached:
            return True
        healthy = read(medium, slot, observed)
        cached.update(observed)
        return healthy

    with patch.object(sp.Medium, "read", skip_recheck):
        try:
            sp.trial(1, "verified", 0)
        except AssertionError as error:
            ensure("fresh read" in str(error), "expected rejection of stale repair credit")
            return
    raise AssertionError("read before an interrupted checkpoint earned credit on wake")


def cases() -> list[Case]:
    return [Case("short-session-deadline", _deadline),
            Case("checkpoint-binding", _checkpoint_binding),
            Case("interrupted-repair", _durability),
            Case("recheck-after-interrupted-verification", _stale_readback)]
