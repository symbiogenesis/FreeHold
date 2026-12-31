# SPDX-License-Identifier: Apache-2.0
"""Controls for [successive packet calls](../vos/holdfast_stream.py#exercise) on one arena."""

from collections.abc import Callable
from typing import TYPE_CHECKING
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import holdfast_stream as stream
from vos.holdfast_native_execution import Machine, Span

if TYPE_CHECKING:
    from vos.holdfast_native_execution import Node


def _reject(call: Callable[[], object], message: str) -> None:
    try:
        call()
    except ValueError as error:
        ensure(message in str(error), f"expected {message}, got {error}")
    else:
        raise AssertionError(f"accepted altered packet stream {message}")


def _generated() -> None:
    empty = bytes((86, 0, 90, 1))
    full = bytes((86, 4, 78, 1, 11, 22, 33, 44))
    partial = bytes((86, 2, 107, 1, 120, 75))
    complete = (empty, full, partial)
    accepted = stream._run(None, complete, b"cb")
    ensure([s.cursor for s in accepted] == [20, 28, 34], "stream control cursor")
    ensure([s.payload for s in accepted] == ["", "0b16212c", "784b"], "stream control payloads")
    ensure(accepted[-1].destination == "56026b01784b0000ad", "stale payload or lost destination suffix")
    ensure(accepted == stream._run(None, complete, bytes(range(256))), "tail influenced the prefix")
    ensure(accepted[-1].events[-4:] == [("R", 32, 120), ("W", 4, 120), ("R", 33, 75), ("W", 5, 75)],
           "copy must read payload again after checksum")
    stats = stream.expected()
    sequences = sum(5**n for n in range(1, 4))
    frames = sum(n * 5**n for n in range(1, 4))
    ensure(stats["streams"] == 2 * sequences + 6 and stats["tail_comparisons"] == sequences,
           "incomplete stream population")
    ensure(stats["accepted"] == stats["closed_views"] == 2 * frames + 5 and stats["refused"] == sequences + 6
           and stats["empty_views"] == 2 * frames // 5 + 5, "missing packets, refusals or view closures")
    # Each complete frame uses 16 fixed accesses and three per payload byte.
    # The extra refusals inspect four headers and one complete eight-byte packet after the scrubs.
    ensure(stats["byte_accesses"] == 2 * frames * (16 + 3 * 2) + 5 * 16 + 4 * 12 + 16,
           "generated access count differs")
    _reject(lambda: stream.exercise({}), "requires the erased validator")


def _literal(value: int) -> Node:
    return {"op": "const_nat", "literal": value, "type": "usize"}


def _program(length: int) -> dict[str, Node]:
    """Synthetic erased instructions for a fixed payload size, with real loads from each frame."""
    dst = {"op": "var", "name": "dst"}
    pkt = {"op": "var", "name": "pkt"}
    body: list[Node] = [
        {"op": "mem_write", "cap": dst, "index": _literal(i), "value": _literal(0)} for i in range(8)
    ]
    body.extend(
        {"op": "val_assign", "dst": f"b{i}", "expr": {"op": "mem_read", "cap": pkt, "index": _literal(i)}}
        for i in range(4 + length)
    )
    body.extend(
        {"op": "mem_write", "cap": dst, "index": _literal(i), "value": {"op": "var", "name": f"b{i}"}}
        for i in range(4)
    )
    body.extend(
        {"op": "mem_write", "cap": dst, "index": _literal(i),
         "value": {"op": "mem_read", "cap": pkt, "index": _literal(i)}}
        for i in range(4, 4 + length)
    )
    sub = {"op": "cap_narrow", "cap": dst, "args": [_literal(4), _literal(length)],
           "bounds_checked": True, "widens_bounds": False}
    view = {"op": "cap_attenuate", "cap": sub, "keep_read": True, "keep_write": False, "raises_perms": False}
    payload = {"op": "construct_value", "ctor": "ValidatedPacket", "args": [_literal(length), view]}
    body.append({"op": "ret", "loans_restored": True,
                 "value": {"op": "construct_value", "ctor": "Ok", "args": [payload]}})
    return {"PrepareAndValidatePacket": {
        "parameters": [{"name": "dst", "mode": "ref"}, {"name": "pkt", "mode": "in"}],
        "result_type": "Result", "frame": {"body": {"op": "seq", "stmts": body}},
    }}


def _mutations() -> None:
    functions = _program(2)
    frames = (stream._frame(b"xK"), stream._frame(b"\x00\xff"))
    tail = b"\x99\x80"

    def run() -> list[stream._Step]:
        return stream._run(functions, frames, tail)

    ensure(run() == stream._run(None, frames, tail), "wrong consecutive interpreter calls")
    body = functions["PrepareAndValidatePacket"]["frame"]["body"]["stmts"]
    body[0], body[1] = body[1], body[0]
    _reject(run, "ordered effects")
    body[0], body[1] = body[1], body[0]
    # Omitting a scrub store subsequently overwritten by the header preserves final bytes.
    store = body.pop(0)
    _reject(run, "ordered effects")
    body.insert(0, store)
    body.insert(-1, {"op": "eval_stmt", "expr": {"op": "mem_read", "cap": {"op": "var", "name": "pkt"},
                                               "index": _literal(6)}})
    _reject(run, "ordered effects")
    body.pop(-2)
    args = body[-1]["value"]["args"][0]["args"]
    args[1]["cap"]["args"][0] = _literal(5)
    _reject(run, "wrong payload view")
    args[1]["cap"]["args"][0] = _literal(4)
    original = stream._Caller.invoke

    def damage(caller: stream._Caller) -> str | None:
        outcome = original(caller)
        caller.machine.arena[8] ^= 1
        return outcome

    with patch.object(stream._Caller, "invoke", damage):
        _reject(run, "suffix")


def _cursor() -> None:
    empty = stream._frame(b"")
    functions = _program(0)
    machine = Machine(functions, bytearray(16) + empty * 2)
    caller = stream._Caller(machine, Span(0, 9, True), Span(16, 8, False))
    ensure(caller.invoke() is None, "empty refused")
    first = caller.live
    if first is None:
        raise AssertionError("empty packet must lend a view")
    _reject(caller.invoke, "still borrowed")
    ensure(caller.close(first) == b"", "empty view yielded bytes")
    caller.invoke()
    _reject(lambda: caller.close(first), "stale")
    ensure(caller.packet == Span(24, 0, False), "empty frames did not consume both headers")
    original = stream._Caller.invoke

    def advance(c: stream._Caller) -> str | None:
        result = original(c)
        c.packet = c.packet.subspan(1, c.packet.length - 1)
        return result

    with patch.object(stream._Caller, "invoke", advance):
        _reject(lambda: stream._run(functions, (empty,), b"cb"), "wrong suffix")
    body = functions["PrepareAndValidatePacket"]["frame"]["body"]
    body["stmts"] = [{"op": "ret", "loans_restored": True,
                      "value": {"op": "construct_value", "ctor": "Err",
                                "args": [{"op": "construct_union", "ctor": "FramingShort"}]}}]

    def refuse() -> list[stream._Step]:
        return stream._run(functions, (), b"cb", "FramingShort")

    ensure(refuse()[0].cursor == 16, "cursor moved on refusal")
    with patch.object(stream._Caller, "invoke", advance):
        _reject(refuse, "wrong suffix")
    _reject(lambda: stream.exercise(functions), "verdict")


def cases() -> list[Case]:
    return [
        Case("generated packet sequences consume only their complete prefixes", _generated),
        Case("stream checks repeated loads, scrub order, payload authority and untouched suffixes", _mutations),
        Case("stream keeps the cursor on refusal and closes even empty views before reuse", _cursor),
    ]
