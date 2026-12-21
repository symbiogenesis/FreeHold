# SPDX-License-Identifier: Apache-2.0
"""Finite synthetic issue-acceptance model for Q22e; no target qualification.

Each phase lists every permitted joint request set. A request is (bank, occupancy)
or (bank, occupancy, hart), where occupancy includes the acceptance cycle and the
hart defaults to zero. Banks accept at most one request per cycle; phase grants
bound total injection at issue. Empty arrivals are explicit alternatives. The
initial state is phase zero with empty banks and nothing in flight. No queue or
stalled transition is modeled: the first permitted set that cannot issue, or that
cannot be accepted when it reaches its bank, refutes universal zero wait.

Refresh reservations start before arrivals in their phase and occupy whole banks
for the stated duration, including that cycle. They must start on idle banks;
neither refresh nor requests may preempt a residual operation. Refresh uses no
injection grant in this synthetic contract; shared refresh ports are not modeled.

A bank's path is the number of cycles a request spends in the fabric between issue
and acceptance at that bank, zero meaning acceptance in the issue cycle. Requests
in flight reach their banks ahead of the phase's own batch, in issue order, and a
request that finds its bank taken on arrival is a queue in the fabric, which the
predicate forbids. One hart's requests must be accepted in issue order, batch order
standing for issue order within a cycle and acceptance within one cycle counting as
ordered: with no queue, a shorter path to a later bank either inverts that order or
costs a wait, and the model reports the inversion rather than inventing the wait.
The drain bound is the longest any reachable state keeps a request in flight,
counted from the boundary after issue through the acceptance cycle, so a path of
one leaves one cycle in flight at the boundary after issue; it is the residue a
partition switch still waits out once the buffer is gone. Occupancy after
acceptance is the bank's and is carried as a wait instead.
"""

from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass

# A request is (bank, occupancy) or (bank, occupancy, hart); `check` refuses any
# other length, so the width is a validated fact rather than a type.
type Request = tuple[int, ...]
type Batch = tuple[Request, ...]
# One request in the fabric: bank, cycles to and including acceptance, occupancy, hart.
type Flight = tuple[int, int, int, int]
type State = tuple[int, tuple[int, ...], tuple[Flight, ...]]
type History[S] = dict[S, tuple[S, Batch] | None]


@dataclass(frozen=True)
class Contract:
    grants: tuple[int, ...]
    arrivals: tuple[tuple[Batch, ...], ...]
    banks: int = 1
    refresh: tuple[Batch, ...] = ()
    paths: tuple[int, ...] = ()


@dataclass(frozen=True)
class Result:
    zero_wait: bool
    states: int
    trace: tuple[Batch, ...] = ()
    failure: State | None = None
    reason: str | None = None
    drain: int | None = None


def _fields(request: Request) -> tuple[int, int, int]:
    """(bank, occupancy, hart), the hart defaulting to zero."""
    bank, occupancy, *rest = request
    return bank, occupancy, rest[0] if rest else 0


def _integer_at_least(value: int, minimum: int) -> bool:
    """Cycle counts and indices are exact integers, including for direct callers."""
    return type(value) is int and value >= minimum


def _validate(contract: Contract) -> tuple[tuple[Batch, ...], tuple[int, ...]]:
    """Refuse a malformed contract; return the refresh and path tables in full."""
    phases = len(contract.grants)
    if (not _integer_at_least(contract.banks, 1) or not phases
            or len(contract.arrivals) != phases
            or any(not _integer_at_least(grant, 0) for grant in contract.grants)):
        raise ValueError("invalid bank count or phase grants")
    for alternatives in contract.arrivals:
        if not alternatives:
            raise ValueError("each phase needs an explicit arrival alternative")
        for batch in alternatives:
            for request in batch:
                if len(request) not in (2, 3):
                    raise ValueError("a request is (bank, occupancy) or (bank, occupancy, hart)")
                bank, occupancy, hart = _fields(request)
                if (not _integer_at_least(bank, 0) or bank >= contract.banks
                        or not _integer_at_least(occupancy, 1)
                        or not _integer_at_least(hart, 0)):
                    raise ValueError("invalid bank, occupancy or hart")
    refresh = contract.refresh or ((),) * phases
    if len(refresh) != phases:
        raise ValueError("refresh must cover every phase")
    for batch in refresh:
        if (any(len(entry) != 2 or not _integer_at_least(entry[0], 0)
                or entry[0] >= contract.banks or not _integer_at_least(entry[1], 1)
                for entry in batch)
                or len({entry[0] for entry in batch}) != len(batch)):
            raise ValueError("invalid refresh bank or occupancy")
    paths = contract.paths or (0,) * contract.banks
    if len(paths) != contract.banks or any(not _integer_at_least(path, 0) for path in paths):
        raise ValueError("paths must state one non-negative fabric latency per bank")
    return refresh, paths


def _backtrack[S](history: History[S], state: S,
                  batch: Batch | None) -> Iterator[tuple[S, Batch]]:
    """Walk first-discovery edges backwards, including a failing issue if present."""
    if batch is not None:
        yield state, batch
    while (edge := history[state]) is not None:
        yield edge
        state = edge[0]


def _trace[S](history: History[S], state: S, batch: Batch | None = None) -> tuple[Batch, ...]:
    batches = [requests for _, requests in _backtrack(history, state, batch)]
    batches.reverse()
    return tuple(batches)


def _reserve(busy: tuple[int, ...], flight: tuple[Flight, ...], refresh: Batch,
             drain: int) -> tuple[list[int], list[Flight], int] | str:
    """Apply refresh and in-flight arrivals once before considering any new issue."""
    reserved = list(busy)
    for bank, duration in refresh:
        if busy[bank]:
            return "refresh-overlap"
        reserved[bank] = duration
    launched: list[Flight] = []
    for bank, remaining, occupancy, hart in flight:
        if remaining > drain:
            drain = remaining
        if remaining > 1:
            launched.append((bank, remaining - 1, occupancy, hart))
        elif reserved[bank]:
            return "path-blocked"
        elif launched and any(other == hart for _, _, _, other in launched):
            return "order-inverted"
        else:
            reserved[bank] = occupancy
    return reserved, launched, drain


def _issue(table: Contract, phase: int, paths: tuple[int, ...], reserved: list[int],
           launched: list[Flight], batch: Batch) -> State | str:
    """Try one joint alternative, preserving the common reservations for its siblings."""
    if len(batch) > table.grants[phase]:
        return "arrival-blocked"
    accepting = reserved.copy()
    issued = launched.copy()
    for request in batch:
        bank, occupancy, hart = _fields(request)
        if paths[bank]:
            issued.append((bank, paths[bank], occupancy, hart))
        elif accepting[bank]:
            return "arrival-blocked"
        elif issued and any(other == hart for _, _, _, other in issued):
            return "order-inverted"
        else:
            accepting[bank] = occupancy
    return ((phase + 1) % len(table.grants),
            tuple(cycles - 1 if cycles else 0 for cycles in accepting), tuple(issued))


def check(contract: Contract) -> Result:
    """Explore to closure, or return a trace reaching an earliest failing cycle.

    A successful result covers arbitrarily many frames of this finite contract,
    including all nondeterministic arrival histories, not just one frame replay.
    """
    refresh, paths = _validate(contract)
    initial: State = (0, (0,) * contract.banks, ())
    pending: deque[State] = deque([initial])
    history: History[State] = {initial: None}
    drain = 0
    while pending:
        state = pending.popleft()
        phase, busy, flight = state
        reservation = _reserve(busy, flight, refresh[phase], drain)
        if isinstance(reservation, str):
            return Result(False, len(history), _trace(history, state), state, reservation)
        reserved, launched, drain = reservation
        for batch in contract.arrivals[phase]:
            successor = _issue(contract, phase, paths, reserved, launched, batch)
            if isinstance(successor, str):
                return Result(False, len(history), _trace(history, state, batch), state, successor)
            if successor not in history:
                history[successor] = (state, batch)
                pending.append(successor)
    return Result(True, len(history), drain=drain)


def scenarios() -> dict[str, Contract]:
    one: Batch = ((0, 1),)
    write: Batch = ((0, 2),)
    far: Batch = ((0, 1),)
    near: Batch = ((1, 1),)
    return {
        "average-gap": Contract((2, 0), (((), one), ((), one))),
        "joint-bank-conflict": Contract((2,), ((one, (*one, *one)),)),
        "frame-wrap": Contract((1, 1), (((), one), ((), write))),
        "restricted-arrivals": Contract((1, 1), (((),), ((), write))),
        "independent-banks": Contract((2,), (((), ((0, 1), (1, 1))),), banks=2),
        "refresh-arrival": Contract((1,), (((), one),), refresh=(one,)),
        "refresh-write-overlap": Contract((1, 1), (((),), ((), write)),
                                          refresh=(one, ())),
        "refresh-wrap": Contract((1, 1), (((), one), ((),)), refresh=((), write)),
        "refresh-quiet-window": Contract((1, 1, 1), (((),), ((),), ((), one)),
                                         refresh=(write, (), ())),
        "refresh-other-bank": Contract((1,), (((), ((1, 1),)),), banks=2,
                                       refresh=(one,)),
        "path-order": Contract((1, 1), ((far,), (near,)), banks=2, paths=(2, 0)),
        "path-equal": Contract((1, 1), ((far,), (near,)), banks=2, paths=(1, 1)),
        "path-other-hart": Contract((1, 1), ((((0, 1, 0),),), (((1, 1, 1),),)),
                                    banks=2, paths=(2, 0)),
        "path-bank-busy": Contract((1, 1), ((write,), (one,)), paths=(1,)),
    }
