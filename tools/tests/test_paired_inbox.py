# SPDX-License-Identifier: Apache-2.0
"""Controls for the [paired inbox model](../vos/paired_inbox.py#Transfer)."""

from collections.abc import Callable
from dataclasses import replace
from functools import partial
from itertools import permutations, product

from tests.harness import Case, ensure
from vos.paired_inbox import (
    CAPACITY,
    Delivery,
    Document,
    Endpoint,
    Inventory,
    RefusalError,
    Request,
    Slot,
    Transaction,
    Transfer,
    decode,
)

A = Endpoint("machine-A", "Alice", "image-A", "letters")
B = Endpoint("machine-B", "Bob", "image-B", "mail")
TX = Transaction(A, B, 13)
BACK = Transaction(B, A, 13)
DOC = Document(Request(TX, 312), bytes(range(256)) * 256)
REPLY = Document(Request(BACK, 452), b"b" * CAPACITY)
SUPPLY = Inventory(sum(slot.size for slot in Slot), len(Slot), 6)


def _reject(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except RefusalError as error:
        ensure(str(error) == reason, f"expected {reason}, received {error}")
    else:
        raise AssertionError(f"missing refusal for {reason}")


def _open(doc: Document = DOC) -> Transfer:
    route = doc.request.transaction
    link = Transfer(route, doc, doc.request, SUPPLY, SUPPLY)
    link.reserve(route.sender, doc)
    link.reserve(route.receiver)
    return link


def _restart(link: Transfer, actor: Endpoint) -> None:
    link.recover(actor, link.head(actor))


def _duplex() -> None:
    pairs = ((_open(), DOC), (_open(REPLY), REPLY))
    handles: list[object] = []
    for slot in Slot:
        for link, doc in pairs:
            tx = doc.request.transaction
            if slot is Slot.QUERY:
                link.reserve(tx.sender)
                link.reserve(tx.receiver)
            frame = link.emit()
            ensure(frame.transaction == tx and frame.slot is slot
                   and frame.extent == slot.size, "wrong public schedule")
            handles.extend((frame.ciphertext, frame.tag))
            _reject(link.emit, "unreserved or spent slot")
            link.receive(frame)
            _reject(partial(link.receive, frame), "unreserved or spent slot")
            if slot is Slot.DATA:
                ensure(link.head(tx.receiver).inbox is None, "staging published")
                link.publish()
                ensure(link.delivery is Delivery.UNKNOWN, "no receipt yet")
            else:
                ensure(link.delivery is Delivery.COMMITTED, "lost authenticated receipt")
            link.advance()
    ensure(len(set(handles)) == len(handles), "shared ciphertext or authentication handle")
    for link, doc in pairs:
        tx = doc.request.transaction
        for endpoint in (tx.sender, tx.receiver):
            _restart(link, endpoint)
            state = link.head(endpoint)
            ensure(state.remaining == Inventory(0, 0, SUPPLY.epochs - 3), "wrong debit")
            ensure(state.reserved == frozenset(Slot), "incomplete reservation")
        ensure(link.head(tx.receiver).inbox == doc, "wrong durable document")
        ensure(link.delivery is Delivery.COMMITTED, "lost receipt after restart")
        _reject(link.emit, "expired")


def _schedule() -> None:
    # Canonicalize fresh opaque atoms in order of first appearance.
    def observe(doc: Document | None) -> list[tuple[Transaction, Slot, int, int, int]]:
        link = Transfer(TX, doc, DOC.request, SUPPLY, SUPPLY)
        atoms: dict[object, int] = {}
        trace: list[tuple[Transaction, Slot, int, int, int]] = []
        for slot in Slot:
            if slot in (Slot.DATA, Slot.QUERY):
                link.reserve(A, doc if slot is Slot.DATA else None)
                link.reserve(B)
            frame = link.emit()
            trace.append((frame.transaction, frame.slot, frame.extent,
                          atoms.setdefault(frame.ciphertext, len(atoms)),
                          atoms.setdefault(frame.tag, len(atoms))))
            link.receive(frame)
            if slot is Slot.DATA:
                if doc is not None:
                    link.publish()
                else:
                    _reject(link.publish, "no live publication")
            link.advance()
        ensure(link.head(B).inbox == doc, "cover changed publication")
        ensure((link.delivery is Delivery.COMMITTED) == (doc is not None), "cover acknowledged")
        return trace

    full = observe(DOC)
    ensure(full == observe(replace(DOC, content=b"\0")) == observe(None), "public shape drift")


def _codec() -> None:
    # Independent wire samples for the private plaintext at the ideal boundary.
    body = b"\x01" + (312).to_bytes(8) + (2).to_bytes(4) + b"OK" + bytes(CAPACITY - 2)
    ensure(decode(TX, Slot.DATA, body) == replace(DOC, content=b"OK"), "different meaning")
    for slot in Slot:
        ensure(decode(TX, slot, bytes(slot.size)) is None, "cover")
        _reject(partial(decode, TX, slot, bytes(slot.size - 1)), "wrong extent")
        _reject(partial(decode, TX, slot, bytes(slot.size + 1)), "wrong extent")
    _reject(partial(decode, TX, Slot.DATA, body[:-1] + b"!"), "invalid payload")
    for length in (0, CAPACITY + 1, 2**32 - 1):
        _reject(partial(decode, TX, Slot.DATA, body[:9] + length.to_bytes(4) + body[13:]),
                "invalid payload")
    _reject(partial(decode, TX, Slot.RECEIPT, b"\2" + body[1:13]), "unexpected content")
    _reject(partial(decode, TX, Slot.STATUS, b"\2" + body[1:9] + bytes(4)), "wrong operation")
    _reject(partial(decode, TX, Slot.QUERY, b"\3" + bytes(12)), "invalid identifier")
    for content in (b"", bytes(CAPACITY + 1)):
        _reject(partial(Document, DOC.request, content), "invalid document")


def _bindings() -> None:
    for alternate in (BACK, replace(TX, epoch=14), replace(TX, sender=replace(A, principal="Eve")),
                      replace(TX, sender=replace(A, image="downgrade")),
                      *(replace(TX, receiver=replace(B, **{field: "other"}))
                        for field in ("device", "principal", "image", "inbox"))):
        _reject(partial(Transfer, alternate, DOC, None, SUPPLY, SUPPLY), "wrong approval")
        _reject(partial(Transfer, alternate, None, DOC.request, SUPPLY, SUPPLY), "wrong admission")
        link = _open()
        forged = replace(link.emit(), transaction=alternate)
        _reject(partial(link.receive, forged), "unauthenticated frame")
        _reject(link.publish, "no live publication")
    for expected in (None, replace(DOC.request, snapshot=399)):
        link = Transfer(TX, DOC, expected, SUPPLY, SUPPLY)
        _reject(partial(link.reserve, A, replace(DOC, content=b"substitution")),
                "unauthorized submission")
        _reject(partial(link.reserve, B, DOC), "unauthorized submission")
        _reject(partial(link.reserve, replace(B, principal="Eve")), "unenrolled endpoint")
        link.reserve(A, DOC)
        link.reserve(B)
        _reject(partial(link.reserve, A, DOC), "already reserved")
        _reject(partial(link.receive, link.emit()), "unapproved publication")
        _reject(link.publish, "no live publication")
        link.advance()
        link.receive(link.emit())
        ensure(link.delivery is Delivery.UNKNOWN, "refusal produced success")


def _barriers() -> None:
    blocked = _open()
    blocked.revoke(A)
    _restart(blocked, A)
    _reject(blocked.emit, "closed route")

    departed = _open()
    frame = departed.emit()
    departed.revoke(A)
    departed.receive(frame)
    departed.publish()
    departed.advance()
    _reject(partial(departed.receive, departed.emit()), "closed route")
    ensure(departed.head(B).inbox == DOC and departed.delivery is Delivery.UNKNOWN,
           "sender cancellation crossed a partition")

    expired = _open()
    expired.receive(expired.emit())
    expired.advance()
    _reject(expired.publish, "publication deadline")
    expired.receive(expired.emit())
    ensure(expired.head(B).inbox is None and expired.delivery is Delivery.UNKNOWN,
           "late publication escaped the service window")


def _reconciliation() -> None:
    for late in (False, True):
        link = _open()
        link.receive(link.emit())
        link.publish()
        link.advance()
        lost = link.emit()
        link.advance()
        _reject(partial(link.reserve, A, DOC), "unauthorized submission")
        link.reserve(A)
        link.reserve(B)
        prior = link.head(B)
        query = link.emit()
        link.receive(query)
        _reject(partial(link.receive, query), "unreserved or spent slot")
        _reject(link.publish, "publication deadline")
        link.advance()
        status = link.emit()
        if late:
            _reject(partial(link.receive, lost), "unauthenticated frame")
            _reject(partial(link.receive, status), "unreserved or spent slot")
            ensure(link.delivery is Delivery.UNKNOWN, "late receipt counted as a live reply")
        else:
            link.receive(status)
            ensure(link.delivery is Delivery.COMMITTED, "reconciliation failed")
        ensure(link.head(B) == prior, "query or late receipt changed the inbox")


def _forgery() -> None:
    for slot, field in product(Slot, ("ciphertext", "tag", "slot", "extent")):
        link = _open()
        for current in Slot:
            if current is Slot.QUERY:
                link.reserve(A)
                link.reserve(B)
            frame = link.emit()
            if current is slot:
                forged = {"ciphertext": replace(frame, ciphertext=object()),
                          "tag": replace(frame, tag=object()),
                          "slot": replace(frame, slot=Slot.DATA if slot is Slot.STATUS else Slot.STATUS),
                          "extent": replace(frame, extent=frame.extent - 1)}[field]
                _reject(partial(link.receive, forged), "unauthenticated frame")
                _reject(partial(link.receive, frame), "unreserved or spent slot")
                ensure(link.delivery is Delivery.UNKNOWN, "forged success")
                if current is Slot.DATA:
                    _reject(link.publish, "no live publication")
                break
            if current is not Slot.RECEIPT:
                link.receive(frame)
            if current is Slot.DATA:
                link.publish()
            link.advance()


def _exhaustion() -> None:
    for supply, reason in (
        (replace(SUPPLY, pad_bytes=Slot.DATA.size + Slot.RECEIPT.size - 1), "pad exhausted"),
        (replace(SUPPLY, authentication_keys=1), "authentication exhausted"),
        (replace(SUPPLY, epochs=0), "epoch budget"),
    ):
        for depleted in (A, B):
            link = Transfer(TX, DOC, DOC.request, supply if depleted == A else SUPPLY,
                            supply if depleted == B else SUPPLY)
            _reject(partial(link.reserve, depleted), reason)
            ensure(link.head(depleted).remaining == supply, "partial reservation")
            if depleted == A:
                link.reserve(B)
                _reject(link.emit, "unreserved or spent slot")
            else:
                link.reserve(A, DOC)
                _reject(partial(link.receive, link.emit()), "unreserved or spent slot")
            _reject(link.publish, "no live publication")
    short = Transfer(TX, DOC, DOC.request, SUPPLY, replace(SUPPLY, epochs=1))
    short.reserve(A, DOC)
    short.reserve(B)
    short.receive(short.emit())
    _reject(short.publish, "epoch budget")
    short.advance()
    short.receive(short.emit())
    ensure(short.head(B).inbox is None and short.delivery is Delivery.UNKNOWN, "unsealed success")


def _rollback() -> None:
    link = Transfer(TX, DOC, DOC.request, SUPPLY, SUPPLY)
    before = link.head(A)
    link.reserve(A, DOC)
    current = link.head(A)
    _reject(partial(link.recover, A, before), "stale or missing head")
    _reject(link.emit, "closed route")
    link.recover(A, current)
    _reject(partial(link.reserve, A, DOC), "already reserved")
    _reject(link.emit, "unreserved or spent slot")

    link = _open()
    earlier = link.head(B)
    link.receive(link.emit())
    link.publish()
    committed = link.head(B)
    link.advance()
    for media in (None, earlier, link.head(A), replace(committed, inbox=None)):
        _reject(partial(link.recover, B, media), "stale or missing head")
        _reject(link.emit, "closed route")
    link.recover(B, committed)
    ensure(link.head(B).inbox == DOC, "recovery changed the published object")
    _reject(link.emit, "unreserved or spent slot")


def _replacement() -> None:
    link = _open()
    old = link.emit()
    link.receive(old)
    link.publish()
    _reject(partial(link.retire, B), "window still active")
    for _ in Slot:
        link.advance()
    prior = link.head(B)
    link.retire(B)
    ensure(link.head(B).committed is None and link.head(B).inbox == DOC, "retirement lost data")
    fence = link.head(B)
    _reject(partial(link.recover, B, prior), "stale or missing head")
    link.recover(B, fence)
    _reject(partial(link.receive, old), "expired")
    tx = Transaction(A, replace(B, device="new-B"), TX.epoch + 1)
    doc = Document(Request(tx, DOC.request.snapshot), b"new content")
    renew = partial(link.replace_peers, tx, doc, doc.request, SUPPLY, SUPPLY)
    _reject(renew, "missing epoch fence")
    link.retire(A)
    _reject(partial(link.replace_peers, TX, DOC, DOC.request, SUPPLY, SUPPLY), "stale enrollment")
    rebuilt = renew()
    _reject(renew, "closed head")
    rebuilt.reserve(A, doc)
    rebuilt.reserve(tx.receiver)
    rebuilt.emit()
    _reject(partial(rebuilt.receive, old), "unauthenticated frame")
    _reject(rebuilt.publish, "no live publication")
    ensure(rebuilt.delivery is Delivery.UNKNOWN, "old response reopened a new namespace")


def _race() -> None:
    # All orderings of two deliveries, two publish attempts, a crash, revocation
    # and expiry. The oracle compares event positions, independently of the state.
    for events in permutations(("deliver", "replay", "publish", "retry", "crash", "cancel", "end")):
        link = _open()
        frame = link.emit()
        first = min(events.index("deliver"), events.index("replay"))
        stop = min(events.index(name) for name in ("crash", "cancel", "end"))
        winner = min((i for i, event in enumerate(events)
                      if event in ("publish", "retry") and first < i < stop), default=len(events))
        writes = 0
        for index, event in enumerate(events):
            if event in ("deliver", "replay"):
                if index == first and first < stop:
                    link.receive(frame)
                else:
                    _blocked(partial(link.receive, frame))
            elif event in ("publish", "retry"):
                if index == winner:
                    link.publish()
                    writes += 1
                else:
                    _blocked(link.publish)
            elif event == "cancel":
                link.revoke(B)
            elif event == "crash":
                _restart(link, B)
            else:
                link.advance()
            current = link.head(B)
            expected = index >= winner
            ensure(writes == int(expected) and current.inbox == (DOC if expected else None)
                   and current.committed == (DOC.request if expected else None),
                   f"wrong durable effect after {events[:index + 1]}")


def _blocked(action: Callable[[], object]) -> None:
    try:
        action()
    except RefusalError:
        return
    raise AssertionError("forbidden effect did not refuse")


def _cuts() -> None:
    # One power cut per side and every channel loss subset. A cut before the first
    # seal has the same state as a fresh start. Cuts are numbered in execution order.
    for sender_cut, receiver_cut, losses in product(range(12), range(12), range(16)):
        _cut_case(sender_cut, receiver_cut, losses)


def _cut_case(sender_cut: int, receiver_cut: int, losses: int) -> None:
    link = Transfer(TX, DOC, DOC.request, SUPPLY, SUPPLY)

    def cut(point: int) -> None:
        if point == sender_cut:
            _restart(link, A)
        if point == receiver_cut:
            _restart(link, B)

    def route(slot: Slot, emit: bool, accept: bool, point: int) -> None:
        frame = link.emit() if emit else None
        if not emit:
            _reject(link.emit, "unreserved or spent slot")
        cut(point)
        if frame is not None and not losses & (1 << (slot.value - 1)):
            if accept:
                link.receive(frame)
            else:
                _reject(partial(link.receive, frame), "unreserved or spent slot")

    cut(0)
    link.reserve(A, DOC)
    link.reserve(B)
    cut(1)
    route(Slot.DATA, sender_cut != 1, receiver_cut not in (1, 2), 2)
    cut(3)
    committed = sender_cut != 1 and receiver_cut not in (1, 2, 3) and not (losses & 1)
    if committed:
        link.publish()
    else:
        _reject(link.publish, "no live publication")
    cut(4)
    link.advance()
    route(Slot.RECEIPT, receiver_cut not in range(1, 5), sender_cut not in range(1, 6), 5)
    cut(6)
    receipt = (committed and receiver_cut != 4 and sender_cut not in range(1, 6)
               and not (losses & 2))
    ensure((link.delivery is Delivery.COMMITTED) == receipt, "wrong first-round verdict")
    link.advance()
    link.reserve(A)
    link.reserve(B)
    cut(7)
    route(Slot.QUERY, sender_cut != 7, receiver_cut not in (7, 8), 8)
    cut(9)
    link.advance()
    route(Slot.STATUS, receiver_cut not in range(7, 10), sender_cut not in range(7, 11), 10)
    cut(11)
    reconciled = (committed and sender_cut not in range(7, 11)
                  and receiver_cut not in range(7, 10) and not (losses & 12))
    ensure((link.delivery is Delivery.COMMITTED) == (receipt or reconciled),
           f"wrong final verdict after cuts {sender_cut}, {receiver_cut}, loss mask {losses}")
    ensure(link.head(B).inbox == (DOC if committed else None), "status altered publication")


def cases() -> list[Case]:
    return [
        Case("two-way-full-documents", _duplex),
        Case("public-schedule-and-cover", _schedule),
        Case("canonical-private-encoding", _codec),
        Case("binding-and-consent", _bindings),
        Case("sender-cancellation-and-deadline", _barriers),
        Case("reconciliation-and-late-receipt", _reconciliation),
        Case("forgery-each-slot", _forgery),
        Case("independent-exhaustion", _exhaustion),
        Case("stale-and-missing-media", _rollback),
        Case("retirement-and-replacement", _replacement),
        Case("publication-races", _race),
        Case("restart-and-frame-loss", _cuts),
    ]
