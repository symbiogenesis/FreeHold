# SPDX-License-Identifier: Apache-2.0
"""Bounded [disaster save](../../docs/implementation/contracts/backup-migration.md#disaster-survivable-saves)
decision over independently supplied topology and authenticated durable facts.
"""

from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    DATA = "data"
    KEY = "key"
    HEAD = "head"


@dataclass(frozen=True)
class Save:
    sequence: int
    schema: bytes
    policy: bytes
    snapshot: bytes


@dataclass(frozen=True)
class Head:
    lineage: bytes
    commit: int
    saves: tuple[Save, ...]
    ciphertext: bytes
    holder_key: bytes


@dataclass(frozen=True)
class Replica:
    name: str
    role: Role
    # Closure over storage, custody, administration, power and connectivity.
    dependencies: frozenset[str]
    authority: str
    powered_ticks: int


@dataclass(frozen=True)
class Envelope:
    source: str
    holder: str
    replicas: tuple[Replica, ...]
    deadline: int
    replacement_ticks: int


@dataclass(frozen=True)
class Receipt:
    """Authentication, custody and the meaning of durable are external inputs."""

    replica: str
    head: Head
    durable: bool


@dataclass(frozen=True)
class Recovery:
    additional_loss: str | None
    witness: str
    data: str
    key: str
    powered_ticks: int


@dataclass(frozen=True)
class Cut:
    """At one possible interruption. A publication changes the protected head atomically."""

    receipts: tuple[Receipt, ...]
    publish: Head | None = None


def _positive(n: int) -> bool:
    return type(n) is int and n > 0


def _name(value: str) -> bool:
    return type(value) is str and bool(value) and value.isascii() and all(
        c.isalnum() or c in "-_" for c in value
    )


def _digest(value: bytes) -> bool:
    return type(value) is bytes and len(value) == 32


def _validate(head: Head) -> None:
    if (not _positive(head.commit) or type(head.saves) is not tuple or not head.saves
            or not all(_digest(d) for d in (head.lineage, head.ciphertext, head.holder_key))):
        raise ValueError("incomplete head identity")
    previous = 0
    for save in head.saves:
        if (not _positive(save.sequence) or not previous < save.sequence <= head.commit
                or not all(_digest(d) for d in (save.schema, save.policy, save.snapshot))):
            raise ValueError("invalid or unordered save identity")
        previous = save.sequence


def _inventory(envelope: Envelope) -> dict[str, Replica]:
    if (not _name(envelope.source) or not _name(envelope.holder)
            or not _positive(envelope.deadline) or not _positive(envelope.replacement_ticks)):
        raise ValueError("invalid recovery envelope")
    sites: dict[str, Replica] = {}
    for replica in envelope.replicas:
        if (not _name(replica.name) or replica.name in sites or not _name(replica.authority)
                or type(replica.role) is not Role or not _positive(replica.powered_ticks)
                or type(replica.dependencies) is not frozenset or not replica.dependencies
                or not all(_name(dep) for dep in replica.dependencies)):
            raise ValueError("invalid recovery inventory")
        if replica.role == Role.KEY and replica.authority != envelope.holder:
            raise ValueError("recovery key outside holder custody")
        sites[replica.name] = replica
    return sites


def _available(sites: dict[str, Replica], head: Head,
               receipts: tuple[Receipt, ...]) -> list[Replica]:
    usable: list[Replica] = []
    seen: set[tuple[str, int]] = set()
    identities = {head.commit: head}
    for receipt in receipts:
        _validate(receipt.head)
        slot = receipt.replica, receipt.head.commit
        if (type(receipt.durable) is not bool or slot in seen
                or receipt.replica not in sites or receipt.head.lineage != head.lineage):
            raise ValueError("unbound or duplicate receipt")
        seen.add(slot)
        replica = sites[receipt.replica]
        if identities.setdefault(receipt.head.commit, receipt.head) != receipt.head:
            raise ValueError("split head at the same commit")
        if receipt.head == head:
            if receipt.durable:
                usable.append(replica)
        elif (replica.role == Role.HEAD and receipt.durable
              and receipt.head.commit > head.commit):
            raise ValueError("current decision predates a durable witness")
    return usable


def recover(envelope: Envelope, head: Head, receipts: tuple[Receipt, ...],
            additional_loss: str | None = None) -> Recovery:
    """Select the fastest complete sequential route for an independent trusted head."""
    _validate(head)
    sites = _inventory(envelope)
    lost = {envelope.source}
    if additional_loss is not None:
        if additional_loss in lost or not any(
                additional_loss in site.dependencies for site in sites.values()):
            raise ValueError("undeclared loss domain")
        lost.add(additional_loss)
    fastest: dict[Role, Replica] = {}
    for site in _available(sites, head, receipts):
        if (site.dependencies.isdisjoint(lost) and
                (site.role not in fastest or site.powered_ticks < fastest[site.role].powered_ticks)):
            fastest[site.role] = site
    ticks = envelope.replacement_ticks + sum(r.powered_ticks for r in fastest.values())
    if len(fastest) != len(Role) or ticks > envelope.deadline:
        raise ValueError(f"no complete recovery within deadline after loss of {sorted(lost)}")
    return Recovery(additional_loss, fastest[Role.HEAD].name, fastest[Role.DATA].name,
                    fastest[Role.KEY].name, ticks)


def acknowledge(envelope: Envelope, head: Head,
                receipts: tuple[Receipt, ...]) -> tuple[Recovery, ...]:
    """Require the source-only cut and every further single failure, including shared sites."""
    _inventory(envelope)
    losses = {dep for site in envelope.replicas for dep in site.dependencies} - {envelope.source}
    intact = recover(envelope, head, receipts)
    return (intact, *(recover(envelope, head, receipts, loss) for loss in sorted(losses)))


def check_rotation(envelope: Envelope, current: Head, cuts: tuple[Cut, ...]) -> Head:
    """Preserve all previous promises through staging, publication and retirement."""
    _validate(current)
    if not cuts or cuts[0].publish is not None:
        raise ValueError("missing pre-publication interruption case")
    for cut in cuts:
        if cut.publish is not None:
            successor = cut.publish
            _validate(successor)
            if (successor.lineage != current.lineage or successor.commit <= current.commit
                    or successor.saves[:len(current.saves)] != current.saves
                    or any(save.sequence <= current.commit
                           for save in successor.saves[len(current.saves):])):
                raise ValueError("successor does not extend the acknowledged history")
            current = successor
        acknowledge(envelope, current, cut.receipts)
    return current
