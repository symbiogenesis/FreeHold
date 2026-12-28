# SPDX-License-Identifier: Apache-2.0
"""Exercise the descriptor oracle and the observations that distinguish defective lowerings."""

import tempfile
from collections.abc import Callable
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import bedrock_emission, descriptor_target, descriptor_trial


def _refuses(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as exc:
        ensure(reason in str(exc), str(exc))
    else:
        raise AssertionError(f"expected refusal for {reason}")


def _wire() -> None:
    profile = descriptor_trial.Profile.load(TOOLS.parent)
    items = descriptor_target._selection(profile)
    accepted = set()
    for item in items:
        actions, fits, status, final = item.outcome(profile, "trace")
        prefix = item.bank[item.src:item.src + item.count] if fits else b""
        end = item.dst + item.capacity
        ensure(final == item.bank[:item.dst] + prefix.ljust(item.capacity, b"\0") + item.bank[end:],
               "prefix, zero tail, source and frame")
        if not fits:
            ensure(actions == [f"W{item.dst + i}" for i in range(item.capacity)]
                   and status == profile.invalid, "length refusal must only zero the destination")
        if status == profile.ok:
            accepted.add((prefix[0], item.src < item.dst))
            for arm in ("external_header", "repeat_read"):
                changed = item.outcome(profile, arm)
                ensure(changed[1:] == (fits, status, final) and changed[0] != actions,
                       "same-result defects need the access history")
    ensure(accepted == {(tag, direction) for tag in range(len(profile.layouts)) for direction in (True, False)},
           "both address orders for each operation")
    # An independently packed flush with an optional deadline, then the same header cut before flags.
    flush = b"\x02ABCD\x01\x02\x03"
    events: list[str] = []
    ensure(profile.check(flush, 1, events) == profile.ok and events == ["H1", "H6", "H7", "H8"],
           "packed deadline and flags")
    events.clear()
    ensure(profile.check(flush[:-1], 1, events) == profile.invalid and events == ["H1", "H6"],
           "truncated deadline must stop before the payload")
    ensure(profile.check(flush[:5] + b"\x00\x04", 1, []) == profile.invalid, "spare flag accepted")
    ensure(profile.check(flush[:5] + b"\x00\x03", 1, []) == profile.ok, "absent deadline")


def _bindings() -> None:
    path = TOOLS / "bedrock2-lowering/DIGESTS.md"
    ensure("descriptor_check.c" in bedrock_emission.records(path), "no recorded header emission")
    with tempfile.TemporaryDirectory() as temp:
        duplicate = Path(temp) / "repeat.md"
        duplicate.write_bytes((path.read_bytes() + b"\n") * 2)
        _refuses(lambda: bedrock_emission.records(duplicate), "duplicate")
    _refuses(lambda: descriptor_trial.checked_sources(TOOLS.parent, b"", b"", b""), "descriptor C")
    _refuses(lambda: descriptor_target._adapt("", descriptor_target._SIGNATURE + " { return 0; }"),
             "unrecognized")


def _effects() -> None:
    symbols = {"__vos_stack": ("data", 128), "__vos_stack_top": ("data", 256)}
    read = "R 11 1 0 2A"
    write = "W 24 1 0 2A"
    expected: list[descriptor_target.Effect] = [("R", 17, 1, 0, 42), ("W", 36, 1, 0, 42)]

    def check(lines: list[str]) -> None:
        descriptor_target._observe(lines, symbols, expected)

    check([read, "W 80 8 1 ABCD", write])
    for bad in ([read, read, write], [read, "W 24 1 0 2B"], [read, "W 24 1 1 2A"],
                [write, read], [read, "W FF 8 0 0", write], [read, write, read]):
        _refuses(lambda bad=bad: check(bad), "effect")
    _refuses(lambda: check([read]), "incomplete")
    _refuses(lambda: check(["T 0 2"]), "invalid")


def cases() -> list[Case]:
    return [Case("staged wire short-circuit and two-sided frame", _wire),
            Case("descriptor source and lowering identities", _bindings),
            Case("scalar effect order, values, width, tags and completeness", _effects)]
