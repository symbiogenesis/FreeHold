# SPDX-License-Identifier: Apache-2.0
"""Finite [paired inbox](../../docs/implementation/contracts/paired-inbox.md).

Each Transfer represents one independently provisioned direction. The frame ledger
models ideal authentication and private opening. Only the issued frames cross
the channel. The two local heads are independently atomic and rollback resistant.
"""

from dataclasses import dataclass, replace
from enum import Enum, auto
from struct import Struct

CAPACITY = 64 * 1024
_HEADER = Struct(">BQI")


class RefusalError(ValueError):
    """A closed route, rejected action or unavailable resource."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise RefusalError(reason)


def _identifier(value: int) -> None:
    _require(type(value) is int and 0 < value < 2**64, "invalid identifier")


@dataclass(frozen=True)
class Endpoint:
    device: str
    principal: str
    image: str
    inbox: str

    def __post_init__(self) -> None:
        _require(all(type(s) is str and s.strip() for s in
                     (self.device, self.principal, self.image, self.inbox)), "missing identity")


@dataclass(frozen=True)
class Transaction:
    sender: Endpoint
    receiver: Endpoint
    epoch: int

    def __post_init__(self) -> None:
        _identifier(self.epoch)
        _require(self.sender.device != self.receiver.device, "loopback enrollment")


@dataclass(frozen=True)
class Request:
    transaction: Transaction
    snapshot: int

    def __post_init__(self) -> None:
        _identifier(self.snapshot)


@dataclass(frozen=True)
class Document:
    request: Request
    content: bytes

    def __post_init__(self) -> None:
        _require(type(self.content) is bytes and 0 < len(self.content) <= CAPACITY,
                 "invalid document")


class Slot(Enum):
    DATA = 1
    RECEIPT = 2
    QUERY = 3
    STATUS = 4

    @property
    def size(self) -> int:
        return _HEADER.size + (CAPACITY if self is Slot.DATA else 0)


class Delivery(Enum):
    UNKNOWN = auto()
    COMMITTED = auto()


type Message = Document | Request | None


def _encode(slot: Slot, message: Message) -> bytes:
    if message is None:
        return bytes(slot.size)
    if isinstance(message, Document):
        content, request = message.content, message.request
    else:
        content, request = b"", message
    _require((slot is Slot.DATA) == bool(content), "wrong message type")
    return (_HEADER.pack(slot.value, request.snapshot, len(content)) + content).ljust(slot.size, b"\0")


def decode(transaction: Transaction, slot: Slot, body: bytes) -> Message:
    """Decode one authenticated envelope. Only the entire all-zero body means cover."""
    _require(type(body) is bytes and len(body) == slot.size, "wrong extent")
    if not any(body):
        return None
    kind, snapshot, length = _HEADER.unpack_from(body)
    _require(kind == slot.value, "wrong operation")
    request = Request(transaction, snapshot)
    payload = body[_HEADER.size:]
    if slot is Slot.DATA:
        _require(0 < length <= CAPACITY and not any(payload[length:]), "invalid payload")
        return Document(request, payload[:length])
    _require(length == 0, "unexpected content")
    return request


@dataclass(frozen=True)
class Frame:
    transaction: Transaction
    slot: Slot
    extent: int
    ciphertext: object
    tag: object


@dataclass(frozen=True)
class Inventory:
    pad_bytes: int
    authentication_keys: int
    epochs: int

    def __post_init__(self) -> None:
        _require(all(type(n) is int and n >= 0 for n in
                     (self.pad_bytes, self.authentication_keys, self.epochs)), "invalid inventory")


@dataclass(frozen=True)
class Head:
    transaction: Transaction
    local: Endpoint
    remaining: Inventory
    reserved: frozenset[Slot] = frozenset()
    attempted: Request | None = None
    delivery: Delivery = Delivery.UNKNOWN
    inbox: Document | None = None
    committed: Request | None = None
    revoked: bool = False
    fenced: bool = False
    successor: Transaction | None = None


class _Local:
    """The sealed head survives restart. The round's unused rights and staging do not."""

    def __init__(self, head: Head) -> None:
        self.head = head
        self.mounted = True
        self.rights: set[Slot] = set()
        self.staged: Document | None = None
        self.queried: Request | None = None

    def live(self) -> None:
        _require(self.mounted and not self.head.fenced and not self.head.revoked, "closed route")

    def seal(self, successor: Head) -> None:
        _require(self.mounted and self.head.successor is None, "closed head")
        budget = successor.remaining
        _require(budget.epochs > 0, "epoch budget")
        self.head = replace(successor, remaining=replace(budget, epochs=budget.epochs - 1))

    def consume(self, slot: Slot) -> None:
        self.live()
        _require(slot in self.rights, "unreserved or spent slot")
        self.rights.remove(slot)

    def burn(self) -> None:
        self.rights.clear()
        self.staged = None
        self.queried = None


class Transfer:
    """One ordered enrollment, with independently authorized publication and receipt."""

    def __init__(self, transaction: Transaction, approval: Document | None,
                 admission: Request | None, sender_supply: Inventory,
                 receiver_supply: Inventory) -> None:
        _require(approval is None or approval.request.transaction == transaction, "wrong approval")
        _require(admission is None or admission.transaction == transaction, "wrong admission")
        self._transaction = transaction
        self._approval = approval
        self._admission = admission
        self._sender = _Local(Head(transaction, transaction.sender, sender_supply))
        self._receiver = _Local(Head(transaction, transaction.receiver, receiver_supply))
        self._schedule = iter(Slot)
        self._slot: Slot | None = next(self._schedule)
        self._sealed: tuple[Frame, bytes] | None = None

    def _local(self, endpoint: Endpoint) -> _Local:
        if endpoint == self._transaction.sender:
            return self._sender
        _require(endpoint == self._transaction.receiver, "unenrolled endpoint")
        return self._receiver

    def head(self, endpoint: Endpoint) -> Head:
        account = self._local(endpoint)
        _require(account.mounted, "unavailable head")
        return account.head

    @property
    def delivery(self) -> Delivery:
        if not self._sender.mounted:
            return Delivery.UNKNOWN
        return self._sender.head.delivery

    def reserve(self, endpoint: Endpoint, submission: Document | None = None) -> None:
        """Seal both slots' allocations before issuing any local right."""
        local = self._local(endpoint)
        local.live()
        if self._slot is Slot.DATA:
            slots = (Slot.DATA, Slot.RECEIPT)
        elif self._slot is Slot.QUERY:
            slots = (Slot.QUERY, Slot.STATUS)
        else:
            raise RefusalError("outside reservation slot")
        previous = local.head
        _require(previous.reserved.isdisjoint(slots), "already reserved")
        attempt = previous.attempted
        if submission is not None:
            _require(local is self._sender and self._slot is Slot.DATA
                     and submission == self._approval, "unauthorized submission")
            attempt = submission.request
        budget = previous.remaining
        cost = sum(slot.size for slot in slots)
        _require(budget.pad_bytes >= cost, "pad exhausted")
        _require(budget.authentication_keys >= len(slots), "authentication exhausted")
        remaining = Inventory(budget.pad_bytes - cost,
                              budget.authentication_keys - len(slots), budget.epochs)
        local.seal(replace(previous, reserved=previous.reserved.union(slots),
                           attempted=attempt, remaining=remaining))
        local.rights.update(slots)

    def emit(self) -> Frame:
        slot = self._slot
        if slot is None:
            raise RefusalError("expired")
        source, sink = self._sender, self._receiver
        message: Message
        if slot in (Slot.DATA, Slot.QUERY):
            source.consume(slot)
            if slot is Slot.DATA:
                message = self._approval if source.head.attempted else None
            else:
                message = source.head.attempted if self.delivery is Delivery.UNKNOWN else None
        else:
            sink.consume(slot)
            committed = sink.head.committed
            message = committed if slot is Slot.RECEIPT or sink.queried == committed else None
        body = _encode(slot, message)
        frame = Frame(self._transaction, slot, len(body), object(), object())
        self._sealed = (frame, body)
        return frame

    def receive(self, frame: Frame) -> None:
        slot = self._slot
        if slot is None:
            raise RefusalError("expired")
        local = self._receiver if slot in (Slot.DATA, Slot.QUERY) else self._sender
        # Charge even a failed attempt. No second verification under this allocation.
        local.consume(slot)
        if self._sealed is None:
            raise RefusalError("no issuance")
        issued, body = self._sealed
        _require(frame.slot is slot and frame.transaction == self._transaction
                 and type(frame.extent) is int and frame.extent == slot.size
                 and frame.ciphertext is issued.ciphertext and frame.tag is issued.tag,
                 "unauthenticated frame")
        message = decode(self._transaction, slot, body)
        if message is None:
            return
        if isinstance(message, Document):
            _require(message.request == self._admission, "unapproved publication")
            local.staged = message
        elif slot is Slot.QUERY:
            _require(message == self._admission, "unapproved query")
            local.queried = message
        else:
            _require(message == local.head.attempted, "unrelated receipt")
            local.seal(replace(local.head, delivery=Delivery.COMMITTED))

    def publish(self) -> None:
        sink = self._receiver
        sink.live()
        _require(self._slot is Slot.DATA, "publication deadline")
        document = sink.staged
        if document is None or document.request != self._admission:
            raise RefusalError("no live publication")
        _require(sink.head.committed is None, "duplicate publication")
        sink.seal(replace(sink.head, inbox=document, committed=document.request))
        sink.staged = None

    def advance(self) -> None:
        """The trusted schedule expires even a slot in which no frame arrived."""
        if self._slot is None:
            raise RefusalError("expired")
        for local in (self._sender, self._receiver):
            local.rights.discard(self._slot)
            local.staged = None
            if self._slot is not Slot.QUERY:
                local.queried = None
        self._sealed = None
        self._slot = next(self._schedule, None)

    def recover(self, endpoint: Endpoint, media: Head | None) -> None:
        local = self._local(endpoint)
        local.burn()
        local.mounted = media == local.head
        _require(local.mounted, "stale or missing head")

    def revoke(self, endpoint: Endpoint) -> None:
        local = self._local(endpoint)
        local.live()
        local.burn()
        local.seal(replace(local.head, revoked=True))

    def retire(self, endpoint: Endpoint) -> None:
        """Permanently fence this epoch in the same seal that retires deduplication."""
        local = self._local(endpoint)
        _require(self._slot is None, "window still active")
        _require(not local.head.fenced, "already retired")
        local.burn()
        local.seal(replace(local.head, fenced=True, committed=None, attempted=None))

    def replace_peers(self, transaction: Transaction, approval: Document | None,
                      admission: Request | None, sender_supply: Inventory,
                      receiver_supply: Inventory) -> Transfer:
        _require(all(local.mounted and local.head.fenced for local in
                     (self._sender, self._receiver)), "missing epoch fence")
        _require(transaction.epoch > self._transaction.epoch, "stale enrollment")
        replacement = Transfer(transaction, approval, admission, sender_supply, receiver_supply)
        # Each predecessor independently consumes its fence. Failure after the first
        # seal strands the pair rather than minting two successors from one epoch.
        for local in (self._sender, self._receiver):
            local.seal(replace(local.head, successor=transaction))
        return replacement
