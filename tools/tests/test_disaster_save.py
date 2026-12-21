# SPDX-License-Identifier: Apache-2.0
"""Independent topology, failure-set and transition controls for disaster acknowledgements."""

from collections.abc import Callable
from dataclasses import replace
from itertools import combinations, product

from tests.harness import Case, ensure
from vos.disaster_save import (
    Cut,
    Envelope,
    Head,
    Receipt,
    Replica,
    Role,
    Save,
    acknowledge,
    check_rotation,
    recover,
)


def _identity(n: int) -> bytes:
    return n.to_bytes(32, "big")


EDIT = Save(1, _identity(2), _identity(3), _identity(4))
OLD = Head(_identity(1), 1, (EDIT,), _identity(5), _identity(6))
NEW = replace(OLD, commit=2, ciphertext=_identity(9), holder_key=_identity(10),
              saves=(EDIT, replace(EDIT, sequence=2, snapshot=_identity(11))))


def _layout() -> Envelope:
    replicas: list[Replica] = []
    for role, index in product(Role, range(2)):
        name = f"{role.value}-{index}"
        owner = "holder" if role == Role.KEY else name
        replicas.append(Replica(name, role, frozenset({name}), owner, 2 + index))
    return Envelope("source", "holder", tuple(replicas), 12, 5)


def _receipts(layout: Envelope, head: Head) -> tuple[Receipt, ...]:
    return tuple(Receipt(r.name, head, True) for r in layout.replicas)


def expected_losses() -> set[str]:
    layout = _layout()
    routes = acknowledge(layout, NEW, _receipts(layout, NEW))
    return {route.additional_loss for route in routes if route.additional_loss is not None}


def _refuse(reason: str, call: Callable[[], object]) -> None:
    try:
        call()
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason}, got {exc}")
        return
    raise AssertionError(f"missing refusal: {reason}")


def _routes() -> None:
    layout = _layout()
    receipts = _receipts(layout, NEW)
    routes = acknowledge(layout, NEW, receipts)
    ensure(expected_losses() == {r.name for r in layout.replicas}, "missing loss case")
    ensure(len(routes) == 7 and routes[0].additional_loss is None, "missing source loss")
    for route in routes:
        for role, selected in ((Role.HEAD, route.witness), (Role.DATA, route.data), (Role.KEY, route.key)):
            primary = f"{role.value}-0"
            expected = f"{role.value}-1" if route.additional_loss == primary else primary
            ensure(selected == expected, f"bad selection {route}")
    _refuse("no complete", lambda: acknowledge(replace(layout, deadline=11), NEW, receipts))
    _refuse("undeclared loss", lambda: recover(layout, NEW, receipts, "foreign"))
    _refuse("undeclared loss", lambda: recover(layout, NEW, receipts, "source"))


def _shared_dependencies() -> None:
    layout = _layout()
    receipts = _receipts(layout, NEW)
    # Every possible subset of the six endpoints shares a single failure mode.
    # Derive the verdict independently from the number of surviving copies by role.
    for count in range(len(receipts) + 1):
        for group in combinations(layout.replicas, count):
            changed = tuple(replace(r, dependencies=r.dependencies | {"power"})
                            if r in group else r for r in layout.replicas)
            # More than one slow path might be needed at once.
            candidate = replace(layout, replicas=changed, deadline=14)
            possible = {r.role for r in layout.replicas if r not in group} == set(Role)
            try:
                routes = acknowledge(candidate, NEW, receipts)
            except ValueError as error:
                ensure(not possible and "no complete" in str(error), f"false refusal {group}: {error}")
            else:
                ensure(possible, f"shared dependency accepted {group}")
                ensure(len(routes) == 7 + int(bool(group)), "wrong loss-set coverage")
    tied = replace(layout.replicas[0], dependencies=frozenset({"source"}))
    _refuse("no complete", lambda: acknowledge(
        replace(layout, replicas=(tied, *layout.replicas[1:])), NEW, receipts))
    custody = tuple(replace(r, authority="vendor") if r.role == Role.KEY else r
                    for r in layout.replicas)
    _refuse("holder custody", lambda: acknowledge(replace(layout, replicas=custody), NEW, receipts))


def _receipts_and_history() -> None:
    layout = _layout()
    receipts = _receipts(layout, NEW)
    for i, receipt in enumerate(receipts):
        for changed in (replace(receipt, durable=False), replace(receipt, head=OLD)):
            bad = (*receipts[:i], changed, *receipts[i+1:])
            _refuse("no complete", lambda bad=bad: acknowledge(layout, NEW, bad))
    for other in (replace(NEW, ciphertext=OLD.ciphertext), replace(NEW, holder_key=OLD.holder_key),
                  replace(NEW, saves=(EDIT,)), replace(NEW, saves=(replace(EDIT, policy=_identity(8)),))):
        split = (*receipts[:-1], replace(receipts[-1], head=other))
        _refuse("split head", lambda split=split: acknowledge(layout, NEW, split))
    _refuse("predates", lambda: acknowledge(layout, OLD, receipts))
    divergent = (*receipts, Receipt("head-0", OLD, True),
                 Receipt("head-1", replace(OLD, ciphertext=NEW.ciphertext), True))
    _refuse("split head", lambda: acknowledge(layout, NEW, divergent))
    _refuse("duplicate receipt", lambda: acknowledge(layout, NEW, (*receipts, receipts[0])))
    _refuse("unbound", lambda: acknowledge(layout, NEW, (replace(receipts[0], replica="x"),)))
    _refuse("incomplete head", lambda: acknowledge(layout, replace(NEW, saves=()), receipts))
    _refuse("unordered", lambda: acknowledge(layout, replace(NEW, saves=NEW.saves[::-1]), receipts))


def _rotation() -> None:
    layout = _layout()
    old, new = _receipts(layout, OLD), _receipts(layout, NEW)
    # Staging data and keys neither publishes the new head nor retires the old one.
    cuts = tuple(Cut((*old, *new[:n])) for n in range(5))
    for n in range(1, len(cuts) + 1):
        ensure(check_rotation(layout, OLD, cuts[:n]) == OLD, "staged publication")
    committed = (*cuts, Cut(old + new, NEW), Cut(new))
    ensure(check_rotation(layout, OLD, committed) == NEW, "new checkpoint unavailable")
    _refuse("no complete", lambda: check_rotation(layout, OLD, (*cuts, Cut(old[1:] + new[:4]))))
    _refuse("no complete", lambda: check_rotation(layout, OLD, (*cuts, Cut(new[:-1], NEW))))
    _refuse("does not extend", lambda: check_rotation(layout, OLD, (*committed, Cut(old, OLD))))
    _refuse("pre-publication", lambda: check_rotation(layout, OLD, (Cut(new, NEW),)))
    for bad in (replace(NEW, saves=NEW.saves[1:]), replace(NEW, lineage=_identity(13)),
                replace(NEW, saves=(replace(EDIT, schema=_identity(14)),)),
                replace(NEW, saves=(replace(EDIT, policy=_identity(15)),))):
        _refuse("does not extend", lambda bad=bad: check_rotation(
            layout, OLD, (*cuts, Cut(_receipts(layout, bad), bad))))


def cases() -> list[Case]:
    return [Case("surviving_routes", _routes), Case("common_losses", _shared_dependencies),
            Case("durable_receipts", _receipts_and_history), Case("rotation_cuts", _rotation)]
