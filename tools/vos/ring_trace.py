# SPDX-License-Identifier: Apache-2.0
"""Observe one initialized copy ring in a scalar notification trace."""

import hashlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from vos import copy_envelope, image, trace
from vos.kernelrun import parse_record

type EffectObserver = Callable[[int, int, str, tuple[int, ...]], None]
type InstructionObserver = Callable[[int, int, int], None]


@dataclass(frozen=True)
class CopySubmitSites:
    argument_stores: tuple[int, int, int, int]
    head_store: int


@dataclass(frozen=True)
class CopyRingLayout:
    ring_base: int
    send_address: int
    notification_identity: int
    tohost: int
    initialize: range
    submit: range
    take: range
    take_index_loads: tuple[int, int]
    take_snapshot: range
    length_output: int
    request_output: int
    drain_checkpoint: int
    submit_sites: CopySubmitSites | None = None
    drain_clock_address: int | None = None


@dataclass(frozen=True)
class SubmittedRequest:
    publication_order: int
    generation: int
    request: int
    operation: int
    payload_bytes: int


@dataclass(frozen=True)
class CompletedTake:
    request: int
    payload_bytes: int
    submission: SubmittedRequest | None = None


@dataclass(frozen=True)
class TakeObservation:
    entry_order: int
    epilogue_order: int
    head: int
    tail: int
    completion: CompletedTake | None

    @property
    def empty(self) -> bool:
        return self.head == self.tail


@dataclass(frozen=True)
class DrainObservation:
    trace_order: int
    queue_high_water: int
    takes: tuple[TakeObservation, ...]
    notification_orders: tuple[int, ...]
    clock_tick: int | None = None

    @property
    def notification_stores(self) -> int:
        return len(self.notification_orders)

    @property
    def completed(self) -> tuple[CompletedTake, ...]:
        return tuple(take.completion for take in self.takes if take.completion is not None)

    @property
    def drained_requests(self) -> int:
        return sum(take.completion is not None for take in self.takes)


@dataclass(frozen=True)
class CopyRingObservation:
    drains: tuple[DrainObservation, ...]
    terminal_order: int
    normalized_trace_sha256: str
    trailing_takes: tuple[TakeObservation, ...]
    trailing_queue_high_water: int
    trailing_notification_orders: tuple[int, ...]
    submissions: tuple[SubmittedRequest, ...] = ()


@dataclass(frozen=True)
class CopyRingInputs:
    elf_sha256: str
    raw_trace_sha256: str
    layout: CopyRingLayout
    capacity: int
    span: int


def observe_bound_copy_ring(elf_bytes: bytes, raw_trace: bytes | Path,
                            expected: CopyRingInputs, *,
                            instruction: InstructionObserver | None = None,
                            effect: EffectObserver | None = None,
                            on_load: Callable[[image.FixedElfLoads], None] | None = None) -> CopyRingObservation:
    """Replay one scalar image and trace, streaming a trace supplied as a file."""
    if hashlib.sha256(elf_bytes).hexdigest() != expected.elf_sha256:
        raise ValueError("scalar ELF differs from its expected digest")
    if isinstance(raw_trace, bytes) and hashlib.sha256(raw_trace).hexdigest() != expected.raw_trace_sha256:
        raise ValueError("raw scalar trace differs from its expected digest")

    elf = copy_envelope.read_fixed_loads(elf_bytes)
    layout = expected.layout

    def loaded(address: int, width: int, flags: int) -> bool:
        return any(segment.flags == flags and segment.address <= address
                   and address + width <= segment.address + len(segment.data)
                   for segment in elf.segments)

    rx = image.PF_R | image.PF_X
    routines = (layout.initialize, layout.submit, layout.take, layout.take_snapshot)
    if (any(scope.step != 4 or scope.start % 4 or scope.stop % 4 or scope.start >= scope.stop
            or not loaded(scope.start, scope.stop - scope.start, rx) for scope in routines)
            or any(left.stop > right.start
                   for left, right in pairwise(sorted(routines, key=lambda scope: scope.start)))):
        raise ValueError("copy ring routines require disjoint aligned loaded code extents")
    checkpoints = (elf.entry, layout.take.stop, layout.drain_checkpoint)
    if layout.submit_sites is not None:
        checkpoints += (layout.submit.stop,)
    if any(pc % 4 or not loaded(pc, 4, rx) for pc in checkpoints):
        raise ValueError("copy ring entry and checkpoints require aligned loaded instructions")

    objects = ((layout.ring_base, 2), (layout.length_output, 8),
               (layout.request_output, 4), (layout.tohost, 8))
    if any(address % width or not loaded(address, width, image.PF_R | image.PF_W)
           for address, width in objects):
        raise ValueError("copy ring objects require aligned loaded writable extents")
    send = layout.send_address
    if (send < 0 or send % 8 or send + 8 > 1 << 64
            or any(send < segment.address + len(segment.data) and segment.address < send + 8
                   for segment in elf.segments)):
        raise ValueError("copy notification word requires aligned MMIO outside loaded extents")
    if on_load is not None:
        on_load(elf)
    if isinstance(raw_trace, bytes):
        return _observe_copy_ring(raw_trace.decode("utf-8").splitlines(), layout,
                                  capacity=expected.capacity, span=expected.span, elf=elf, effect=effect,
                                  instruction=instruction)

    digest = hashlib.sha256()
    with raw_trace.open("rb") as stream:
        def traced_lines() -> Iterator[str]:
            for line in stream:
                digest.update(line)
                yield line.decode("utf-8")

        result = _observe_copy_ring(traced_lines(), layout, capacity=expected.capacity,
                                    span=expected.span, elf=elf, effect=effect, instruction=instruction)
    if digest.hexdigest() != expected.raw_trace_sha256:
        raise ValueError("raw scalar trace differs from its expected digest")
    return result


def observe_copy_ring(lines: Iterable[str], layout: CopyRingLayout, *, capacity: int,
                      span: int) -> CopyRingObservation:
    """Use every index publication up to each drain checkpoint and count send writes.

    The caller supplies the actual image's adapter extents and MMIO layout. The
    observer expects an isolated reset followed by ordinary one-slot publications
    and takes, whose index bytes the [target layout unit](../../components/copy-service/src/target_layout.c)
    checks. A send to the paired identity counts once even when the pending bit
    was already set. Trace order is an instruction index. The caller selects the
    first instruction after the observed drain for its checkpoint. The fixed
    caller's length and request outputs must both be written by the snapshot
    before the adapter publishes a take. Each take's queue snapshot comes from
    the adapter's two index loads and is checked against the preceding stores.
    An instrumented submit records its ABI argument stores and binds the
    published arguments to the subsequent take in FIFO order.
    When the checkpoint loads the composition's clock, each drain also
    records the exact tick read by that instruction.
    Takes, occupancy and sends after the final checkpoint remain visible
    through the terminal write.
    """
    return _observe_copy_ring(lines, layout, capacity=capacity, span=span, elf=None)


def _observe_copy_ring(lines: Iterable[str], layout: CopyRingLayout, *, capacity: int,
                       span: int, elf: copy_envelope.FixedElfLoads | None,
                       instruction: InstructionObserver | None = None,
                       effect: EffectObserver | None = None) -> CopyRingObservation:
    if not 0 < capacity < span <= 256:
        raise ValueError("copy ring requires a bounded single-byte index")
    head_load, tail_load = layout.take_index_loads
    if (not layout.take.start < head_load < tail_load
            or head_load not in layout.take or tail_load not in layout.take):
        raise ValueError("copy take index loads require ordered sites within the adapter")
    submit_stores = () if layout.submit_sites is None else layout.submit_sites.argument_stores
    head_store = None if layout.submit_sites is None else layout.submit_sites.head_store
    if head_store is not None and (
            any(pc not in layout.submit for pc in (*submit_stores, head_store))
            or any(left >= right for left, right in pairwise((layout.submit.start, *submit_stores, head_store)))):
        raise ValueError("copy submit argument stores require ordered sites within the adapter")
    output_widths = {layout.length_output: 8, layout.request_output: 4}
    extents = [(layout.ring_base, 2), (layout.send_address, 8), (layout.tohost, 8),
               (layout.length_output, 8), (layout.request_output, 4)]
    clock = layout.drain_clock_address
    if clock is not None:
        if type(clock) is not int or clock % 8 or not 0 <= clock <= (1 << 64) - 8:
            raise ValueError("copy drain clock requires an aligned 64-bit MMIO word")
        if elf is not None and any(clock < segment.address + len(segment.data) and segment.address < clock + 8
                                   for segment in elf.segments):
            raise ValueError("copy drain clock word overlaps loaded extents")
        extents.append((clock, 8))
    extents.sort()
    if any(base + width > following for (base, width), (following, _) in pairwise(extents)):
        raise ValueError("overlapping copy observation addresses")

    executable = (() if elf is None else
                  tuple(segment for segment in elf.segments if segment.flags == image.PF_R | image.PF_X))
    digest = trace.CommitDigest()
    drains: list[DrainObservation] = []
    takes: list[TakeObservation] = []
    notification_orders: list[int] = []
    submissions: list[SubmittedRequest] = []
    pending: deque[SubmittedRequest] = deque()
    submit_arguments: list[int] | None = None
    submit_frame = 0
    published_submit = False
    indices: list[int] = []
    outputs: dict[int, int] = {}
    order = pc = last_send_order = -1
    initialized = head = tail = high_water = 0
    take_entry: int | None = None
    completion: CompletedTake | None = None
    drain_tick: int | None = None
    terminal = False

    def close_drain(tick: int | None) -> None:
        nonlocal high_water
        previous = drains[-1].clock_tick if drains else None
        if tick is not None and previous is not None and tick <= previous:
            raise ValueError("copy drain clock ticks do not strictly increase")
        drains.append(DrainObservation(order, high_water, tuple(takes), tuple(notification_orders), tick))
        takes.clear()
        notification_orders.clear()
        high_water = (head - tail) % span

    for raw in lines:
        text = raw.rstrip()
        if not trace.COMMIT_RE.fullmatch(text):
            if text and text.lstrip().split(maxsplit=1)[0] in {"I", "X", "S", "C", "R", "W", "T"}:
                raise ValueError("malformed scalar commit record")
            continue
        if terminal:
            raise ValueError("commit records follow the terminal write")
        record = trace.ORDER_RE.sub("I ", text)
        digest.add(record)
        kind, fields = parse_record(record)
        if kind == "I":
            if clock is not None and pc == layout.drain_checkpoint:
                if drain_tick is None:
                    raise ValueError("copy drain checkpoint lacks its clock read")
                close_drain(drain_tick)
                drain_tick = None
            if pc == head_store and not published_submit:
                raise ValueError("copy submit head store instruction lacks its ring write")
            next_order = int(text.split(maxsplit=2)[1])
            if next_order != order + 1:
                raise ValueError("nonconsecutive scalar trace order")
            order, pc = next_order, fields[0]
            if elf is not None:
                if order == 0 and pc != elf.entry:
                    raise ValueError("scalar trace starts outside the ELF entry")
                segment = next((load for load in executable
                                if load.address <= pc <= load.address + len(load.data) - 4), None)
                if pc % 4 or segment is None:
                    raise ValueError("scalar trace instruction is outside aligned ELF text")
                offset = pc - segment.address
                if fields[1] != int.from_bytes(segment.data[offset:offset + 4], "little"):
                    raise ValueError("scalar trace instruction word differs from ELF text")
            if instruction is not None:
                instruction(order, pc, fields[1])
            if head_store is not None and pc == layout.submit.start:
                if submit_arguments is not None or take_entry is not None or initialized != 2:
                    raise ValueError("copy submit enters outside an initialized, quiescent boundary")
                submit_arguments = []
                published_submit = False
            if pc == head_store and (
                    submit_arguments is None or len(submit_arguments) != len(submit_stores) or published_submit):
                raise ValueError("copy submit publishes without one complete argument set")
            if head_store is not None and pc == layout.submit.stop:
                if submit_arguments is None or len(submit_arguments) != len(submit_stores):
                    raise ValueError("copy submit returns without its argument stores")
                submit_arguments = None
            if pc == layout.take.start:
                if take_entry is not None:
                    raise ValueError("copy take reenters before its return")
                if initialized != 2:
                    raise ValueError("copy take enters before ring initialization")
                if submit_arguments is not None:
                    raise ValueError("copy take enters during an active scalar submit")
                take_entry = order
            if pc == layout.take.stop:
                if take_entry is None or outputs:
                    raise ValueError("copy take return has unmatched output stores")
                if len(indices) != 2:
                    raise ValueError("copy take returns without both index reads")
                takes.append(TakeObservation(take_entry, order, indices[0], indices[1], completion))
                take_entry = completion = None
                indices.clear()
            if pc == layout.drain_checkpoint:
                if initialized != 2 or take_entry is not None or submit_arguments is not None:
                    raise ValueError("drain outside an initialized, quiescent take boundary")
                if clock is None:
                    close_drain(None)
            continue
        if order < 0 or kind == "T":
            raise ValueError("effects before an instruction or trap in scalar trace")
        if kind in ("R", "W") and (fields[1] <= 0 or len(text.rsplit(" ", 1)[1]) != 2 * fields[1]):
            raise ValueError("invalid scalar memory effect width")
        if effect is not None:
            effect(order, pc, kind, fields)
        if clock is not None and pc == layout.drain_checkpoint and kind in ("R", "W"):
            if kind != "R" or fields[:3] != (clock, 8, 0) or drain_tick is not None:
                raise ValueError("copy drain checkpoint requires one exact untagged clock read")
            drain_tick = fields[3]
            continue
        if kind == "R" and pc in layout.take_index_loads:
            index = int(pc == tail_load)
            expected = layout.ring_base + index, 1, 0, (head, tail)[index]
            if take_entry is None or len(indices) != index or fields != expected:
                raise ValueError("copy take index read differs from its ordered ring snapshot")
            indices.append(fields[3])
        if kind != "W":
            continue

        address, width, tag, value = fields
        if pc in submit_stores:
            index = submit_stores.index(pc)
            # These are the generation, request, operation and length spills in
            # [the target submit adapter](../../components/copy-service/src/atomic_target.s).
            frame_offset, expected_width = ((32, 4), (36, 4), (40, 4), (64, 8))[index]
            if index == 0:
                submit_frame = address - frame_offset
            if (submit_arguments is None or len(submit_arguments) != index or tag
                    or submit_frame < 0 or submit_frame % 8 or address != submit_frame + frame_offset
                    or width != expected_width or address + width > 1 << 64
                    or any(address < base + size and base < address + width for base, size in extents)):
                raise ValueError("invalid copy submit argument store")
            submit_arguments.append(value)
            continue
        if pc == head_store and fields != (layout.ring_base, 1, 0, (head + 1) % span):
            raise ValueError("copy submit head store instruction has an invalid ring write")
        offset = address - layout.ring_base
        if offset < 2 and offset + width > 0:
            if offset not in (0, 1) or width != 1 or tag:
                raise ValueError("invalid copy ring index store")
            if initialized < 2:
                if pc not in layout.initialize or offset != initialized or value != 0:
                    raise ValueError("copy ring initialization does not publish zero indices in order")
                initialized += 1
            elif offset == 0 and pc in layout.submit and value == (head + 1) % span:
                if take_entry is not None:
                    raise ValueError("copy submit publishes during an active scalar take")
                if head_store is not None:
                    if pc != head_store:
                        raise ValueError("unexpected copy ring head publication site")
                    if submit_arguments is None or published_submit:
                        raise ValueError("copy submit publishes without one complete argument set")
                    generation, request, operation, length = submit_arguments
                    submission = SubmittedRequest(order, generation, request, operation, length)
                    submissions.append(submission)
                    pending.append(submission)
                    published_submit = True
                head = value
            elif offset == 1 and pc in layout.take and value == (tail + 1) % span:
                if (take_entry is None or completion is not None
                        or outputs.keys() != output_widths.keys()):
                    raise ValueError("copy take publishes without one complete pair of outputs")
                if len(indices) != 2 or indices[0] == indices[1]:
                    raise ValueError("copy take publishes without a nonempty ring snapshot")
                request, length = outputs[layout.request_output], outputs[layout.length_output]
                submission = pending.popleft() if pending else None
                if head_store is not None and (
                        submission is None or (request, length) != (submission.request, submission.payload_bytes)):
                    raise ValueError("copy take outputs differ from the oldest published request")
                completion = CompletedTake(request, length, submission)
                outputs.clear()
                tail = value
            else:
                raise ValueError("unexpected copy ring index publication")
            occupancy = (head - tail) % span
            if occupancy > capacity:
                raise ValueError("copy ring occupancy exceeds capacity")
            high_water = max(high_water, occupancy)
        elif address < layout.send_address + 8 and layout.send_address < address + width:
            if (address, width, tag) != (layout.send_address, 8, 0):
                raise ValueError("invalid notification send store")
            if order == last_send_order:
                raise ValueError("multiple notification sends under one scalar instruction")
            last_send_order = order
            if initialized == 2 and value == layout.notification_identity:
                notification_orders.append(order)
        elif address < layout.tohost + 8 and layout.tohost < address + width:
            if (address, width, tag, value) != (layout.tohost, 8, 0, 1):
                raise ValueError("scalar trace does not terminate with HTIF success")
            terminal = True
        elif any(address < base + size and base < address + width for base, size in output_widths.items()):
            if (output_widths.get(address) != width or tag or take_entry is None or len(indices) != 2
                    or completion is not None or pc not in layout.take_snapshot or address in outputs):
                raise ValueError("invalid copy take output store")
            outputs[address] = value

    if not terminal or not drains or take_entry is not None or submit_arguments is not None:
        raise ValueError("scalar trace requires a completed drain and terminal write")
    return CopyRingObservation(tuple(drains), order, digest.hexdigest(), tuple(takes),
                               high_water, tuple(notification_orders), tuple(submissions))
