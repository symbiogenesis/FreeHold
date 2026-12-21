# SPDX-License-Identifier: Apache-2.0
"""Finite pool/heap reference and independent observable-history qualification.

The size-class plan is admitted once. Allocation does no bounds rounding. Holder
maps and barriers use the existing revocation reference. This is a host reference,
not a native pool service or a claim of source-to-binary correspondence.
"""

from collections.abc import Mapping
from contextlib import suppress
from copy import copy
from dataclasses import dataclass, field
from typing import Literal

from vos import revocation as rev
from vos.memplan import representable_granule

type Event = tuple[str, tuple[int, ...]]
type Phase = Literal["free", "live", "pending", "barrier", "sweeping"]


class PoolError(ValueError):
    """A request cannot be accepted within the declared pool."""


def _naturals(*values: int) -> bool:
    """The reference's identifiers and byte operands inhabit Gallina's nat."""
    return all(type(value) is int and value >= 0 for value in values)


def _granules(base: int, top: int) -> range:
    """Revocation bits touched by a nonempty half-open byte extent."""
    return range(base // rev.GRANULE, (top + rev.GRANULE - 1) // rev.GRANULE)


def _reserve(extents: list[tuple[int, int]], base: int, top: int, owner: str) -> None:
    # R-08-005a. Another extent shares a bit exactly when it intersects
    # this extent rounded out to whole granules. Report byte overlaps first.
    bits = _granules(base, top)
    first, limit = bits.start * rev.GRANULE, bits.stop * rev.GRANULE
    shared = False
    for lo, hi in extents:
        if first < hi and lo < limit:
            if base < hi and lo < top:
                raise PoolError(f"{owner} overlap")
            shared = True
    if shared:
        raise PoolError(f"{owner} share a revocation granule")
    extents.append((base, top))


@dataclass(frozen=True)
class SizeClass:
    length: int
    alignment: int

    def exact(self) -> bool:
        # The shared plan owns compressed-bound arithmetic. This call runs at
        # composition admission, never in allocate().
        if not _naturals(self.length, self.alignment):
            return False
        granule = representable_granule(self.length)
        return (self.length > 0 and self.alignment > 0
                and self.length % granule == 0 and self.alignment % granule == 0)


@dataclass(frozen=True)
class Plan:
    island: int
    memory_class: int
    base: int
    span: int
    classes: tuple[SizeClass, ...]
    slots: tuple[tuple[int, int], ...]  # (base, class index), fixed by composition
    quarantine_allowance: int

    def validate(self) -> None:
        if (not _naturals(self.island, self.memory_class, self.base, self.span,
                          self.quarantine_allowance) or self.span == 0
                or not self.classes or not self.slots
                or not all(_naturals(base, cls) for base, cls in self.slots)):
            raise PoolError("pool shape or quarantine allowance")
        if not all(c.exact() for c in self.classes):
            raise PoolError("class is not exactly representable")
        if self.quarantine_allowance < sum(self.classes[c].length
                                           for _, c in self.slots
                                           if c < len(self.classes)):
            raise PoolError("pool shape or quarantine allowance")
        extents: list[tuple[int, int]] = []
        for base, cls in self.slots:
            if not 0 <= cls < len(self.classes):
                raise PoolError("class is outside the composition table")
            kind = self.classes[cls]
            top = base + kind.length
            if base % kind.alignment or not self.base <= base < top <= self.base + self.span:
                raise PoolError("slot is unaligned or outside its arena")
            _reserve(extents, base, top, "composition slots")


@dataclass(frozen=True)
class Grant:
    holder: int
    slot: int
    base: int
    length: int
    serial: int
    issuer: object = field(repr=False)


@dataclass
class Slot:
    phase: Phase = "free"
    grant: Grant | None = None
    composition: rev.Composition | None = None
    retirement: rev.State | None = None
    child: Pool | None = None


@dataclass
class Pool:
    plan: Plan
    slots: list[Slot] = field(init=False)
    history: list[Event] = field(default_factory=list, init=False)
    memory: dict[int, int] = field(default_factory=dict, init=False)
    sweep_members: tuple[int, ...] | None = field(default=None, init=False)
    serial: int = field(default=0, init=False)
    epoch: int = field(default=0, init=False)
    issuer: object = field(default_factory=object, init=False, repr=False)
    parent: tuple[Pool, Grant] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.plan.validate()
        self.slots = [Slot() for _ in self.plan.slots]

    def allocate(self, holder: int, cls: int, launch_island: int) -> Grant:
        self.check_parent()
        if not _naturals(holder, cls, launch_island):
            raise PoolError("allocation holder, class and island must be nonnegative integers")
        if launch_island != self.plan.island:
            raise PoolError("foreign launch island")
        if cls >= len(self.plan.classes):
            raise PoolError("holder or class outside composition")
        for index, ((base, kind), slot) in enumerate(zip(self.plan.slots, self.slots, strict=True)):
            if kind == cls and slot.phase == "free":
                if self.serial == rev.MAX_EPOCH:
                    raise PoolError("allocation identity exhausted")
                self.serial += 1
                length = self.plan.classes[cls].length
                grant = Grant(holder, index, base, length, self.serial, self.issuer)
                for address in range(base, base + length):
                    self.memory[address] = 0
                self.history.extend([("Zero", (base, length)),
                                     ("Grant", (holder, cls, base, base, length))])
                slot.phase, slot.grant = "live", grant
                return grant
        raise PoolError("chunk class exhausted")

    def live(self, grant: Grant) -> Slot:
        if self.parent is not None:
            self.check_parent()
        return self._live_slot(grant)

    def _live_slot(self, grant: Grant) -> Slot:
        if not _naturals(grant.holder, grant.slot, grant.base, grant.length, grant.serial):
            raise PoolError("grant fields must be nonnegative integers")
        if grant.issuer is not self.issuer:
            raise PoolError("foreign grant issuer")
        if not 0 <= grant.slot < len(self.slots):
            raise PoolError("unknown grant")
        slot = self.slots[grant.slot]
        if slot.phase != "live" or slot.grant != grant:
            raise PoolError("stale or foreign grant")
        return slot

    def check_parent(self) -> None:
        current: Pool = self
        fast: Pool = self
        while current.parent is not None:
            current, grant = current.parent
            current._live_slot(grant)
            # Floyd's cycle check keeps the walk finite without a depth cap.
            if fast.parent is not None and fast.parent[0].parent is not None:
                fast = fast.parent[0].parent[0]
                if fast is current:
                    raise PoolError("cycle in heap ancestry")

    def write(self, grant: Grant, offset: int, value: int) -> None:
        if self.live(grant).child is not None:
            raise PoolError("chunk is owned by its heap")
        if (not _naturals(offset, value) or offset >= grant.length or value >= 256):
            raise PoolError("write outside allocation or byte range")
        self.memory[grant.base + offset] = value
        self.history.append(("Write", (grant.base + offset, value)))

    def release(self, grant: Grant) -> None:
        slot = self.live(grant)
        cls = self.plan.slots[grant.slot][1]
        # Local abstract holder indices are used by the existing revocation
        # reference; the enclosing pool's island is checked at allocation.
        cap = rev.Capability(grant.base, grant.base + grant.length)
        holders = (rev.Holder("register", "live", 0, cap),
                   rev.Holder("saved", "saved", 0, cap),
                   rev.Holder("outside-copy", "memory", 0, cap))
        comp = rev.Composition(frozenset(h.name for h in holders),
                               frozenset({"saved", "outside-copy"}),
                               frozenset((0, bit) for bit in _granules(cap.base, cap.top)),
                               frozenset({0}), frozenset())
        state = rev.State(holders, loans=frozenset(), pending_proxies=frozenset(),
                          accepted_transfers=0, device_issue_closed=True, epoch=self.epoch)
        published = rev.publish(comp, state)
        slot.phase, slot.composition = "pending", comp
        slot.retirement, self.epoch = published, published.epoch
        self.history.append(("Release", (grant.base, cls)))

    def clear_registers(self, index: int) -> None:
        self.check_parent()
        if not _naturals(index) or index >= len(self.slots):
            raise PoolError("slot index outside pool")
        slot = self.slots[index]
        if slot.phase != "pending" or slot.retirement is None:
            raise PoolError("no pending retirement")
        slot.retirement = rev.clear_core(slot.retirement, 0)

    def barrier(self) -> None:
        self.check_parent()
        pending = [slot for slot in self.slots if slot.phase == "pending"]
        if not pending:
            raise PoolError("no pending retirement")
        completed: list[rev.State] = []
        for slot in pending:
            if slot.composition is None or slot.retirement is None:
                raise PoolError("missing holder inventory")
            completed.append(rev.complete(slot.composition, slot.retirement))
        # Transactional: a retained register in any chunk changes no phases.
        for slot, state in zip(pending, completed, strict=True):
            slot.phase, slot.retirement = "barrier", state
        self.history.append(("BarrierDone", ()))

    def sweep_begin(self) -> None:
        self.check_parent()
        if self.sweep_members is not None:
            raise PoolError("sweep already active")
        members = tuple(i for i, s in enumerate(self.slots) if s.phase == "barrier")
        if not members:
            raise PoolError("no post-barrier quarantine")
        for index in members:
            slot = self.slots[index]
            if slot.composition is None or slot.retirement is None:
                raise PoolError("missing holder inventory")
            slot.retirement = rev.start_sweep(slot.composition, slot.retirement)
            slot.phase = "sweeping"
        self.sweep_members = members
        self.history.append(("SweepBegin", ()))

    def sweep_end(self) -> None:
        self.check_parent()
        if self.sweep_members is None:
            raise PoolError("no sweep active")
        for index in self.sweep_members:
            slot = self.slots[index]
            if slot.composition is None or slot.retirement is None:
                raise PoolError("missing holder inventory")
            state = slot.retirement
            for name in sorted(slot.composition.swept):
                state = rev.sweep(slot.composition, state, name)
            slot.retirement = rev.reuse(slot.composition, state)
            slot.phase, slot.grant, slot.child = "free", None, None
        self.sweep_members = None
        self.history.append(("SweepEnd", ()))

    def heap(self, grant: Grant, classes: tuple[SizeClass, ...],
             slots: tuple[tuple[int, int], ...]) -> Pool:
        slot = self.live(grant)
        if slot.child is not None:
            raise PoolError("chunk already has a heap owner")
        child = Pool(Plan(self.plan.island, self.plan.memory_class, grant.base,
                          grant.length, classes, slots, grant.length))
        child.parent = (self, grant)
        child.memory = self.memory
        slot.child = child
        return child


def history_errors(plan: Plan, history: list[Event]) -> frozenset[str]:
    """Independent history observer matching ElasticDomain's four predicates."""
    errors: set[str] = set()
    live: dict[int, int] = {}
    memory: dict[int, int] = {}
    # Each barrier covers a prefix of outstanding releases. A sweep takes
    # that prefix at its last begin, even if another barrier arrives mid-pass.
    pending: list[tuple[int, int]] = []
    covered = sweeping = 0
    for event, args in history:
        if event == "Grant":
            _, cls, base, cap_base, cap_length = args
            if not 0 <= cls < len(plan.classes):
                errors.add("bounds")
                continue
            kind = plan.classes[cls]
            top = base + kind.length
            if any(base < old + length and old < top for old, length in live.items()):
                errors.add("overlap")
            if (not kind.exact() or base % kind.alignment or cap_base != base
                    or cap_length != kind.length or base < plan.base
                    or top > plan.base + plan.span):
                errors.add("bounds")
            if any(memory.get(address, 19) != 0 for address in range(base, top)):
                errors.add("zero")
            if pending and any(base < old + length and old < top for old, length in pending):
                errors.add("reuse")
            live[base] = kind.length
        elif event == "Release":
            base, cls = args
            live.pop(base, None)
            pending.append((base, plan.classes[cls].length))
        elif event == "Write":
            memory[args[0]] = args[1]
        elif event == "Zero":
            for address in range(args[0], args[0] + args[1]):
                memory[address] = 0
        elif event == "BarrierDone":
            covered = len(pending)
        elif event == "SweepBegin":
            sweeping = covered
        elif event == "SweepEnd" and sweeping:
            del pending[:sweeping]
            covered -= sweeping
            sweeping = 0
    return frozenset(errors)


def fixture() -> Pool:
    return Pool(Plan(0, 0, 64, 64, (SizeClass(16, 16), SizeClass(32, 32)),
                     ((64, 0), (80, 0), (96, 1)), 64))


@dataclass(frozen=True)
class DomainPools:
    """One composition-owned pool per occupied island and memory class."""
    pools: Mapping[tuple[int, int], Pool]
    launch_islands: Mapping[int, int]

    def __post_init__(self) -> None:
        # Admission owns these bindings. Callers may keep and mutate their input
        # maps, but cannot redirect a member or replace an arena after validation.
        # The referenced pools retain their mutable allocation/retirement state.
        object.__setattr__(self, "pools", frozendict(self.pools))
        object.__setattr__(self, "launch_islands", frozendict(self.launch_islands))
        if not self.pools or not self.launch_islands:
            raise PoolError("empty domain composition")
        if (not all(_naturals(*key) for key in self.pools)
                or not all(_naturals(holder, island)
                           for holder, island in self.launch_islands.items())):
            raise PoolError("domain composition identifiers must be nonnegative integers")
        islands = set(self.launch_islands.values())
        classes = {cls for _, cls in self.pools}
        # With equal counts, looking up the required pairs also excludes
        # foreign keys. Sparse inputs fail before we enumerate the product.
        if (len(self.pools) != len(islands) * len(classes)
                or any((island, cls) not in self.pools for island in islands for cls in classes)):
            raise PoolError("missing per-island memory-class pool")
        extents: list[tuple[int, int]] = []
        for key, pool in self.pools.items():
            if key != (pool.plan.island, pool.plan.memory_class):
                raise PoolError("pool bound to a different island or class")
            # R-15-002 gives all islands and memory classes one physical address
            # space. The whole owned arena is reserved, including unused gaps.
            base, top = pool.plan.base, pool.plan.base + pool.plan.span
            _reserve(extents, base, top, "physical pool extents")

    def allocate(self, holder: int, memory_class: int, cls: int) -> Grant:
        if not _naturals(holder, memory_class, cls):
            raise PoolError("allocation holder, memory class and class must be nonnegative integers")
        if holder not in self.launch_islands:
            raise PoolError("member has no placed launch core")
        island = self.launch_islands[holder]
        if (island, memory_class) not in self.pools:
            raise PoolError("memory class outside composition")
        return self.pools[island, memory_class].allocate(holder, cls, island)


# The bounded campaign's command alphabet: two allocations, a write and release, a
# register clear, a barrier, and a sweep's two ends.
COMMANDS = 7


def apply_command(pool: Pool, command: int) -> None:
    """One letter of the command alphabet. A refused command keeps whatever it recorded
    before the refusal, which is the deterministic refusal a history retains."""
    with suppress(PoolError, rev.RevocationError, StopIteration):
        if command < 2:
            pool.allocate(1 + command, command, 0)
        elif command == 2:
            grant = next(s.grant for s in pool.slots if s.phase == "live")
            if grant is not None:
                pool.write(grant, 0, 7)
                pool.release(grant)
        elif command == 3:
            for i, slot in enumerate(pool.slots):
                if slot.phase == "pending":
                    pool.clear_registers(i)
        elif command == 4:
            pool.barrier()
        elif command == 5:
            pool.sweep_begin()
        else:
            pool.sweep_end()


def _fork(pool: Pool) -> Pool:
    """An independent continuation of a fixture pool.

    The slots, the history and the memory are copied, the only state a command mutates
    in place; everything else a command replaces rather than mutates, so it is shared.
    The alphabet builds no heap, so no slot carries a child pool to share.
    """
    branch = copy(pool)
    branch.slots = [copy(slot) for slot in pool.slots]
    branch.history = list(pool.history)
    branch.memory = dict(pool.memory)
    return branch


def generated_histories(depth: int = 4) -> list[list[Event]]:
    """Enumerate every bounded command word, retaining deterministic refusals.

    The words come in lexicographic order and each prefix runs once: every continuation
    forks the pool its prefix left, so each word's history is the one replaying the word
    on a fresh fixture records.
    """
    if not _naturals(depth) or depth > 5:
        raise PoolError("campaign depth outside finite budget")
    histories: list[list[Event]] = []

    def extend(pool: Pool, remaining: int) -> None:
        if not remaining:
            histories.append(pool.history)
            return
        for command in range(COMMANDS):
            branch = _fork(pool)
            apply_command(branch, command)
            extend(branch, remaining - 1)

    extend(fixture(), depth)
    return histories
