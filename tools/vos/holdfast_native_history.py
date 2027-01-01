# SPDX-License-Identifier: Apache-2.0
"""Check the Stage 0 byte histories at the boundary of each erased helper."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos.holdfast_native_execution import Machine, PolicyRefusalError, Span

if TYPE_CHECKING:
    from vos.holdfast_native_execution import ByteEvent, Node


def _record(
    before: bytes, events: list[ByteEvent], destination: Span, *, suspended: bool = False, origin: int = 4096,
) -> bytes:
    """Reconstruct the last scalar store at every byte of the initialized caller arena."""
    memory = bytearray(before)
    for op, offset, value in events:
        if type(offset) is not int or not 0 <= offset < len(memory) or not 0 <= origin + offset < (1 << 36):
            raise ValueError("Stage 0 history leaves the physical arena")
        if type(value) is not int or not 0 <= value <= 255:
            raise ValueError("Stage 0 history requires a byte")
        if op == "W":
            if suspended or not destination.writable or not 0 <= offset - destination.base < destination.length:
                raise ValueError("Stage 0 history has no live write authority")
            memory[offset] = value
        elif op != "R" or memory[offset] != value:
            raise ValueError("Stage 0 history disagrees with the last store")
    return bytes(memory)


@dataclass(frozen=True)
class _Probe:
    function: str
    destination: Span
    args: tuple[object, ...]
    before: bytes
    events: list[ByteEvent]
    result: object = None
    trap: bool = False


def _probes() -> Iterator[_Probe]:
    for length in (8, 7):
        values = tuple(range(1, 9))
        writes = [("W", 2 + i, byte) for i, byte in enumerate(values[:length])]
        yield _Probe("WritePacket8", Span(2, length, True), values, b"\xff" * 12, writes, trap=length < 8)
    for length in (9, 3):
        writes = [("W", 2 + i, 0) for i in range(length)]
        writes.append(("W", 2, 86))
        if length >= 4:
            writes.append(("W", 5, 1))
        yield _Probe("PrepareSliceHeader", Span(2, length, True), (), b"\xff" * 12, writes,
                     Span(2, 4, False), trap=length < 4)
    for checksum in (107, 106):
        data = bytes((86, 2, checksum, 1, 17, 34, 222, 173))
        events = [("W", i, 0) for i in range(8)]
        events.extend(("R", 9 + i, byte) for i, byte in enumerate(data[:6]))
        result: object = ("Err", "ChecksumRejected")
        if checksum == 107:
            events.extend(("W", i, byte) for i, byte in enumerate(data[:4]))
            for i in (4, 5):
                events.extend((("R", 9 + i, data[i]), ("W", i, data[i])))
            result = ("Ok", ("ValidatedPacket", 2, Span(4, 2, False)))
        yield _Probe("PrepareAndValidatePacket", Span(0, 9, True), (Span(9, 8, False),), b"\xaa" * 9 + data, events, result)
    # The erased helper checks both slices before copying. The whole-service
    # projection folds slices into indexed accesses and can trap after writes
    # when called directly outside the helper's declared extent preconditions.
    for extent, count in ((4, 2), (4, 3), (2, 2)):
        trap = count > 2 or count + 1 > extent
        events = [] if trap else [("R", 3, 21), ("W", 0, 21), ("R", 4, 22), ("W", 1, 22)]
        yield _Probe("CopyStagedPrefix", Span(0, 2, True), (Span(2, extent, False), 1, count),
                     bytes((90, 91, 100, 21, 22, 23)), events, trap=trap)


def _run(program: Mapping[str, Node], probe: _Probe, after: bytes) -> None:
    machine = Machine(program, bytearray(probe.before))
    try:
        result = machine.call(probe.function, probe.destination, *probe.args)
    except ValueError as error:
        if not probe.trap or str(error) != "Stage 0 span bounds exceeded":
            raise
    else:
        if probe.trap or result != probe.result:
            raise ValueError(f"{probe.function} history exit differs")
    if machine.events != probe.events or machine.arena != after or machine.field_writes:
        raise ValueError(f"{probe.function} history or caller frame differs")


def exercise(programs: Mapping[str, Mapping[str, Node]] | None) -> dict[str, list[dict[str, object]]]:
    """Compare actual raw client operations when available and reconstruct all retained cases offline."""
    histories: dict[str, list[dict[str, object]]] = {}
    for probe in _probes():
        after = _record(probe.before, probe.events, probe.destination)
        if programs is not None:
            name = "copy_service" if probe.function == "CopyStagedPrefix" else "first_slice"
            _run(programs[name], probe, after)
        histories.setdefault(probe.function, []).append({
            "bounds_trap": probe.trap, "accesses": len(probe.events), "after": after.hex(),
        })
    return histories


def _mixed_loans(program: Mapping[str, Node] | None) -> dict[str, dict[str, object]]:
    """Project RangeReview's two shared readers, exclusive tail, scratch and prior loan onto byte copies."""
    before = bytes(range(20, 28))
    prior = Span(7, 1, False)
    batch = (Span(1, 2, False), Span(2, 2, False), Span(4, 2, True), Span(2, 0, True))
    results: dict[str, dict[str, object]] = {}
    for label, src, dst, count, calls in (
        ("shared", 2, 6, 1, 2),
        ("exclusive-read", 3, 0, 2, 1),
        ("exclusive-write", 2, 4, 1, 1),
        ("shared-write", 6, 2, 1, 1),
        ("prior-write", 2, 6, 2, 1),
    ):
        # Predict the first conflict from the reserved cells, independently of the interpreter's range checks.
        destination = Span(dst, count, True)
        source = Span(src, count, False)
        prefix: list[ByteEvent] = [("R", 7, before[7])]
        denied = None
        for i in list(range(count)) * calls:
            if src + i in (4, 5):
                denied = "read", src + i
                break
            prefix.append(("R", src + i, before[src + i]))
            if dst + i in (1, 2, 3, 4, 5, 7):
                denied = "write", dst + i
                break
            prefix.append(("W", dst + i, before[src + i]))
        after = _record(before, prefix, destination)
        if program is not None:
            machine = Machine(program, bytearray(before))
            with machine.reserve(prior):
                machine._load(7)
                try:
                    with machine.reserve(*batch):
                        for _ in range(calls):
                            if machine.call("CopyStagedPrefix", destination, source, 0, count) is not None:
                                raise ValueError("mixed caller loan changed the copy result")
                except PolicyRefusalError as error:
                    if denied is None or str(error) != (
                        f"Stage 0 {denied[0]} conflicts with a caller loan at offset {denied[1]}"
                    ):
                        raise
                else:
                    if denied is not None:
                        raise ValueError(f"mixed caller loan did not refuse {label}")
                if machine.loans != (prior,):
                    raise ValueError("mixed caller loan did not restore the prior loan")
            if machine.loans or machine.events != prefix or machine.arena != after or machine.field_writes:
                raise ValueError(f"mixed caller loan {label} changed the access prefix or caller frame")
        results[f"CopyStagedPrefix.{label}"] = {"denied": denied, "events": prefix, "after": after.hex()}
    return results


def guard_controls(
    programs: Mapping[str, Mapping[str, Node]] | None, *, mixed: bool = False,
) -> dict[str, dict[str, object]]:
    """Deny one byte before access and check the private prefix preceding each refusal."""
    probes = {p.function: p for p in _probes() if not p.trap and p.function in ("WritePacket8", "CopyStagedPrefix")}
    results: dict[str, dict[str, object]] = {}
    for client, function, loans, origin, reason, index in (
        ("first_slice", "WritePacket8", (Span(9, 1, False),), 4096, "caller loan", 7),
        ("first_slice", "WritePacket8", (), (1 << 36) - 9, "write leaves physical memory", 7),
        ("copy_service", "CopyStagedPrefix", (Span(1, 1, False),), 4096, "caller loan", 3),
        ("copy_service", "CopyStagedPrefix", (), (1 << 36) - 4, "read leaves physical memory", 2),
    ):
        probe = probes[function]
        prefix = probe.events[:index]
        after = _record(probe.before, prefix, probe.destination, origin=origin)
        if programs is not None:
            private = Machine(programs[client], bytearray(probe.before), origin=origin)
            try:
                with private.reserve(*loans):
                    private.call(function, probe.destination, *probe.args)
            except PolicyRefusalError as error:
                if reason not in str(error):
                    raise
            else:
                raise ValueError(f"{function} guard did not refuse {reason}")
            if private.events != prefix or private.arena != after or private.field_writes:
                raise ValueError(f"{function} guard stopped at the wrong access")
        op, offset, _ = probe.events[index]
        results[f"{function}.{'loan' if loans else 'physical'}"] = {
            "denied_operation": op, "denied_offset": offset, "prior_accesses": index,
        }
    if mixed:
        results.update(_mixed_loans(programs["copy_service"] if programs is not None else None))
    return results
