# SPDX-License-Identifier: Apache-2.0
"""Replay successive packets on one arena using the [erased interpreter](holdfast_native_execution.py#Machine)."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import product
from typing import TYPE_CHECKING, Final, NamedTuple

from vos.holdfast_native_execution import Machine, Span
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from vos.holdfast_native_execution import ByteEvent, Node

_DST: Final = Span(0, 9, True)
_BASE: Final = 16


def _frame(payload: bytes) -> bytes:
    check = 0x5A ^ len(payload)
    for byte in payload:
        check ^= byte
    return bytes((0x56, len(payload), check, 1)) + payload


class _Step(NamedTuple):
    cursor: int
    error: str | None
    payload: str | None
    destination: str
    events: list[ByteEvent]


@dataclass
class _Caller:
    """The caller owns the input cursor and withholds the destination until the view closes."""

    machine: Machine
    dst: Span
    packet: Span
    live: Span | None = None

    def invoke(self) -> str | None:
        if self.live is not None:
            raise ValueError("packet stream destination still borrowed")
        src = self.packet
        self.machine.loaned = range(src.base, src.base + src.length)
        result = self.machine.call("PrepareAndValidatePacket", self.dst, src)
        match result:
            case ("Ok", ("ValidatedPacket", copied, Span() as view)):
                if (type(copied) is not int or not 0 <= copied <= 4
                        or view != Span(self.dst.base + 4, copied, False)):
                    raise ValueError("packet stream returned the wrong payload view")
                consumed = 4 + copied
                self.packet = src.subspan(consumed, src.length - consumed)
                self.live = view
                return None
            case ("Err", str(reason)):
                return reason
            case _:
                raise ValueError("invalid packet stream result")

    def close(self, view: Span) -> bytes:
        if self.live is not view:
            raise ValueError("stale packet stream view")
        payload = bytes(self.machine.arena[self.machine.bounds(view)])
        self.live = None
        return payload


def _effects(dst: Span, cursor: int, frame: bytes, error: str | None) -> list[ByteEvent]:
    """Predict accesses from isolated frame bytes, without inspecting the rest of the stream."""
    if error == "FramingShort":
        return []
    events: list[ByteEvent] = [("W", dst.base + i, 0) for i in range(8)]
    reads = frame if error in (None, "ChecksumRejected") else frame[:4]
    events.extend(("R", cursor + i, byte) for i, byte in enumerate(reads))
    if error is None:
        events.extend(("W", dst.base + i, byte) for i, byte in enumerate(frame[:4]))
        for i, byte in enumerate(frame[4:], 4):
            events.extend((("R", cursor + i, byte), ("W", dst.base + i, byte)))
    return events


def _observe(caller: _Caller, end: int, reference: bytearray, step: _Step) -> None:
    machine = caller.machine
    start = len(machine.events)
    if caller.invoke() != step.error:
        raise ValueError("packet stream verdict differs")
    if caller.packet != Span(step.cursor, end - step.cursor, False):
        raise ValueError("packet stream advanced to the wrong suffix")
    if machine.events[start:] != step.events or machine.field_writes:
        raise ValueError("packet stream ordered effects differ")
    if machine.arena != reference:
        raise ValueError("packet stream changed the scrub, payload, suffix or caller bytes")
    view = caller.live
    if step.error is not None:
        if view is not None:
            raise ValueError("packet stream refusal lent the destination")
        return
    if view is None:
        raise ValueError("packet stream success lacks a view")
    # Even a zero-length loan prevents the next scrub until the caller closes it.
    try:
        caller.invoke()
    except ValueError as error:
        if "still borrowed" not in str(error):
            raise
    else:
        raise ValueError("packet stream reused a borrowed destination")
    if caller.close(view).hex() != step.payload or caller.live is not None:
        raise ValueError("packet stream view contents or release differ")
    if machine.events[start:] != step.events or machine.arena != reference:
        raise ValueError("packet stream borrowed destination changed before reuse")


def _run(functions: Mapping[str, Node] | None, frames: tuple[bytes, ...], tail: bytes,
         refusal: str | None = None, *, dst: Span = _DST) -> list[_Step]:
    data = b"".join(frames) + tail
    end = _BASE + len(data)
    reference = bytearray((0xA5 + i) % 256 for i in range(max(end, dst.base + dst.length) + 3))
    reference[_BASE:end] = data
    caller = None if functions is None else _Caller(
        Machine(functions, reference.copy()), dst, Span(_BASE, len(data), False),
    )
    cursor = _BASE
    history = []
    # The expected cursor comes from the generated frame boundaries, never from the returned length.
    for index, frame in enumerate((*frames, tail) if refusal is not None else frames):
        error = refusal if index == len(frames) else None
        events = _effects(dst, cursor, frame, error)
        if error != "FramingShort":
            prefix = frame if error is None else b""
            reference[dst.base:dst.base + 8] = prefix.ljust(8, b"\0")
        if error is None:
            cursor += len(frame)
        step = _Step(cursor, error, frame[4:].hex() if error is None else None,
                     reference[dst.base:dst.base + dst.length].hex(), events)
        if caller is not None:
            _observe(caller, end, reference, step)
        history.append(step)
    if reference[cursor:end] != tail:
        raise ValueError("packet stream did not leave the requested tail")
    return history


def _campaign(functions: Mapping[str, Node] | None) -> dict[str, int | str]:
    frames = tuple(map(_frame, (b"", b"\xff", b"xK", b"\x00\x56\x01", bytes((11, 22, 33, 44)))))
    empty, _, partial, _, full = frames
    histories = []
    prefixes = 0
    for depth in range(1, 4):
        for sequence in product(frames, repeat=depth):
            isolated = _run(functions, sequence, b"")
            extended = _run(functions, sequence, b"cb", "FramingShort")
            if isolated != extended[:-1]:
                raise ValueError("packet stream changed prefix effects with the unread tail")
            histories.extend((isolated, extended))
            prefixes += 1

    # A one-byte over-advance past the empty frame cuts the magic byte off the next header.
    for tail, reason in (
        (full[1:] + partial + b"cb", "BadMagicOrFlags"),
        (partial[:-1], "LengthOutOfBounds"),
        (b"\x56\x05\x00\x00", "BadMagicOrFlags"),
        (b"\x56\x05\x00\x01" + bytes(5), "LengthOutOfBounds"),
        (full[:-1] + bytes([full[-1] ^ 1]), "ChecksumRejected"),
    ):
        histories.append(_run(functions, (empty,), tail, reason))
    histories.append(_run(functions, (), empty + b"cb", "FramingShort", dst=Span(_BASE + 4, 8, True)))
    steps = [step for history in histories for step in history]
    accepted = sum(step.error is None for step in steps)
    return {
        "streams": len(histories), "tail_comparisons": prefixes,
        "accepted": accepted, "refused": len(steps) - accepted,
        "closed_views": sum(step.payload is not None for step in steps),
        "empty_views": sum(step.payload == "" for step in steps),
        "byte_accesses": sum(len(step.events) for step in steps),
        "history_sha256": digest_bytes(json.dumps(histories, separators=(",", ":")).encode("ascii")),
    }


def expected() -> dict[str, int | str]:
    """Reconstruct the receipt from the generated inputs without calling the interpreter."""
    return _campaign(None)


def exercise(functions: Mapping[str, Node]) -> dict[str, int | str]:
    """Check each transition of the supplied erased program against the isolated frame oracle."""
    if not functions or "PrepareAndValidatePacket" not in functions:
        raise ValueError("packet stream requires the erased validator")
    return _campaign(functions)
