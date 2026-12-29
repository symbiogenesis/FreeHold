# SPDX-License-Identifier: Apache-2.0
"""Single-image scalar supervisor/copy integration, with bounded private reset.

This joins the real non-ASR context protocol and copy payload/notification path.
The copy allocation remains continuously owned; only the separate small exposed
grant slots are retired. Physical WCET, independent submission and full boot remain
outside this checkpoint.
"""

import hashlib
import json
import os
from collections import deque
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from vos import (
    asm,
    boot,
    boot_handoff,
    compiler_provenance,
    copy_notification,
    copy_partition,
    copy_service,
    copy_target,
    dialect,
    image,
    jsonc,
    kernel_restore,
    kernel_target,
    lifecycle_target,
    model_build_receipt,
    receipts,
    scalar_client,
    scalar_wiring,
    shared_simulator,
    supervisor_context,
    supervisor_image,
    trace,
)
from vos import compiler_diff as cd
from vos.boot_target import compiler_inputs

LIMITS = ("Explicit reset composition; persistent private copy allocation, separate small retired "
          "grant slots. Serialized observation only. Independent submission, physical WCET, "
          "full boot roster and ring bitmap coverage remain open.")
INPUTS = (*lifecycle_target.INPUTS, *copy_partition.INPUTS, "tools/vos/scalar_join.py",
          scalar_client.UNIT, "tools/vos/scalar_client.py",
          "tools/vos/scalar_wiring.py", "tools/vos/encoding_sites.py", "tools/vos/composition_packet.py",
          "tools/vos/supervisor_context.py", "tools/vos/boot.py",
          "tools/vos/shared_simulator.py", "tools/vos/simulator_build.py",
          "tools/vos/native_build.py", "tools/vos/toolenv.py")
MAX_ROWS = 24  # At most12 supervisor stages, each with its fixed copy row.


@dataclass(frozen=True)
class Publication:
    trace_order: int
    reaction: int
    pc: int
    words: tuple[int, ...]


@dataclass(frozen=True)
class WireTrace:
    requests: tuple[Publication, ...]
    acknowledgments: tuple[Publication, ...]
    later_reads: tuple[int, ...]


@dataclass
class CopyReset:
    base: int
    begin_order: int
    last_store_order: int
    bytes_cleared: int = 0
    end_order: int | None = None
    valid: bool = True

    def store(self, order: int, at_clear_instruction: bool, fields: tuple[int, ...]) -> None:
        if (not at_clear_instruction or order <= self.last_store_order
                or self.bytes_cleared == copy_partition.OWNED_BYTES
                or fields != (self.base + self.bytes_cleared, 8, 0, 0)):
            self.valid = False
            return
        self.bytes_cleared += 8
        self.last_store_order = order

    def report(self, retirement: dict[str, int | str | None], finish_order: int) -> dict[str, int] | None:
        bitmap_readback = retirement["bitmap_readback_trace_order"]
        acknowledgment = retirement["ack_trace_order"]
        sequence = retirement["sequence"]
        if (not self.valid or self.bytes_cleared != copy_partition.OWNED_BYTES
                or self.end_order is None or not isinstance(bitmap_readback, int)
                or not isinstance(acknowledgment, int) or not isinstance(sequence, int)
                or not (bitmap_readback < self.begin_order < self.last_store_order < self.end_order
                        < finish_order < acknowledgment)):
            return None
        return {"retirement_sequence": sequence, "span_base": self.base, "cleared_bytes": self.bytes_cleared,
                "begin_trace_order": self.begin_order, "end_trace_order": self.end_order,
                "finish_trace_order": finish_order}


def wire_trace(lines: Iterable[str], *, request: int, acknowledgment: int,
               request_words: int, acknowledgment_words: int,
               supervisor_entry: int, supervisor_top: int) -> WireTrace:
    """Decode actual byte writes and sequence-last stores, never a C overlay.

    Repeated acknowledgment publication refreshes the same result; only a new
    sequence contributes another result. A later read must be in a supervisor
    reaction after the one which published that request.
    """
    memory: dict[int, int] = {}
    requests: list[Publication] = []
    acknowledgments: list[Publication] = []
    reads: list[int] = []
    order = reaction = pc = 0
    last_ack = 0
    request_reactions: dict[int, int] = {}
    for line in lines:
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            continue
        kind, parsed_order, fields, _ = parsed
        if kind == "I":
            order = parsed_order if parsed_order is not None else 0
            pc = fields[0]
            if pc == supervisor_entry:
                reaction += 1
        elif kind == "W":
            address, width, tag, value = fields
            if tag or not (request <= address < request + request_words * 8 or
                           acknowledgment <= address < acknowledgment + acknowledgment_words * 8):
                continue
            for offset in range(width):
                memory[address + offset] = (value >> (offset * 8)) & 255
            if width == 8 and value != 0 and address in (request, acknowledgment):
                count = request_words if address == request else acknowledgment_words
                words = tuple(sum(memory.get(address + word * 8 + byte, 0) << (byte * 8)
                                  for byte in range(8)) for word in range(count))
                publication = Publication(order, reaction, pc, words)
                if address == request:
                    requests.append(publication)
                    request_reactions[value] = reaction
                elif value != last_ack:
                    acknowledgments.append(publication)
                    last_ack = value
        elif kind == "R":
            address, width, tag, value = fields
            if (address == acknowledgment and width == 8 and not tag and value != 0
                    and supervisor_entry <= pc < supervisor_top
                    and value in request_reactions and reaction > request_reactions[value]
                    and value not in reads):
                reads.append(value)
    return WireTrace(tuple(requests), tuple(acknowledgments), tuple(reads))


def retirement_acknowledgments(
    wire: WireTrace, bitmap_effects: list[tuple[int, str, int]], old_mask: int,
    layout: dict[str, int],
) -> list[dict[str, int | str | None]]:
    """Join scalar retirement outcomes to the bitmap's observed transition."""
    operation = layout["OP_RETIRE"]
    requests = [row for row in wire.requests if row.words[layout["REQ_OPERATION"]] == operation]
    acks = [row for row in wire.acknowledgments if row.words[layout["ACK_OPERATION"]] == operation]
    if len(requests) != len(acks):
        raise ValueError("missing scalar retirement request or acknowledgment")
    observations: list[dict[str, int | str | None]] = []
    last_ack_order = -1
    matched_effects = 0
    for request, ack in zip(requests, acks, strict=True):
        sequence = request.words[layout["REQ_SEQUENCE"]]
        members = request.words[layout["REQ_MEMBERS"]]
        request_epoch = request.words[layout["REQ_EPOCH"]]
        reported_epoch = ack.words[layout["ACK_EPOCH"]]
        status = ack.words[layout["ACK_STATUS"]]
        if (sequence != ack.words[layout["ACK_SEQUENCE"]] or members != ack.words[layout["ACK_MEMBERS"]]
                or not last_ack_order < request.trace_order < ack.trace_order
                or not 0 <= status < len(supervisor_context.STATUS)):
            raise ValueError("invalid scalar retirement acknowledgment")
        effects = [effect for effect in bitmap_effects if request.trace_order < effect[0] < ack.trace_order]
        before_order = published_order = readback_order = None
        before_word = published_word = readback_word = None
        if effects:
            if [kind for _, kind, _ in effects] != ["before", "publish", "readback"]:
                raise ValueError("scalar retirement requires one ordered bitmap read, publication and readback")
            (before_order, _, before_word), (published_order, _, published_word), (readback_order, _, readback_word) = effects
            if not before_order < published_order < readback_order or published_word != readback_word:
                raise ValueError("scalar retirement bitmap readback does not match publication")
            if before_word & old_mask or published_word != before_word | old_mask:
                raise ValueError("scalar retirement bitmap publication does not add exactly the old grant bits")
        if status == layout["STATUS_OK"] and (
            not effects or not members or reported_epoch != request_epoch + 1
            or ack.words[layout["ACK_PHASE"]] != layout["PHASE_RETIRED"]
            or ack.words[layout["ACK_STARTED"]] & members
        ):
            raise ValueError("successful scalar retirement has incomplete publication evidence")
        matched_effects += len(effects)
        observations.append({
            "sequence": sequence,
            "members": members,
            "request_epoch": request_epoch,
            "reported_epoch": reported_epoch,
            "request_trace_order": request.trace_order,
            "bitmap_before_trace_order": before_order,
            "previous_bitmap_word": before_word,
            "bitmap_trace_order": published_order,
            "published_bitmap_word": published_word,
            "added_bitmap_mask": old_mask if effects else None,
            "bitmap_readback_trace_order": readback_order,
            "observed_bitmap_word": readback_word,
            "ack_trace_order": ack.trace_order,
            "ack_clock_sample": ack.words[layout["ACK_NOW"]],
            "status": supervisor_context.STATUS[status],
        })
        last_ack_order = ack.trace_order
    if matched_effects != len(bitmap_effects):
        raise ValueError("unpaired scalar retirement bitmap effect")
    return observations


def table_rows(first_deadline: int, boundary: int, copy_slot: int,
               count: int = MAX_ROWS) -> list[tuple[str, int, int]]:
    """Immutable role, release and next deadline; no request or outcome input."""
    rows = []
    deadline = first_deadline
    for index in range(count):
        role = "copy" if index % 2 == 0 else "supervisor"
        release = deadline + boundary
        deadline = release + (copy_slot if role == "copy" else lifecycle_target.SLOT)
        rows.append((role, release, deadline))
    return rows


def source(root: Path, kernel: str, supervisor: str, copy: str,
           windows: tuple[int, int], bitmap: tuple[int, int], boundary: int,
           service_slot: int, defect: str = "none", *, generated_manifest: bool = False,
           image_manifest: bool = False, client: str | None = None) -> str:
    """Compose stable owner hooks; never rewrite another emitter's assembly."""
    generated_manifest = generated_manifest or image_manifest
    scheduled = defect == "scheduled"
    if scheduled and (client is None or not client):
        raise ValueError("scheduled recovery requires the compiled client")
    interrupted = defect in ("interrupted", "scheduled")
    if interrupted and not image_manifest:
        raise ValueError("interrupted publication requires the image manifest")
    if defect not in ("none", "stale", "incomplete", "manifest-write") and not interrupted:
        raise ValueError("unknown scalar join control")
    if defect == "manifest-write" and not generated_manifest:
        raise ValueError("manifest-write control requires the checked production manifest")
    layout = supervisor_context.layout(root)
    address, cap, call, roots = (lifecycle_target._address, lifecycle_target._cap,
                                lifecycle_target._call, lifecycle_target._root)
    send, pending, _ = copy_notification.layout(root)
    init = [*cap(20, "lifecycle_owned_span", copy_partition.OWNED_BYTES, 0xfe),
            "    sc c20, 96(c31)",
            *cap(20, f"lifecycle_owned_span + {copy_partition.STACK_OFFSET}",
                 copy_partition.STACK_BYTES, 0xfe),
            f"    li x5, {copy_partition.STACK_BYTES}", "    cincoffset c20, c20, x5",
            "    sc c20, 104(c31)", "    la c20, scalar_join_copy_code",
            f"    li x5, {copy_partition.CODE_BYTES}", "    csetbounds c20, c20, x5",
            "    li x5, 0x1cb", "    candperm c20, c20, x5",
            "    cgetbase x5, c20", "    li x6, scalar_join_copy_code",
            "    li x3, 20", "    bne x5, x6, lifecycle_fail",
            "    li x5, scalar_join_copy_entry", "    csetaddr c20, c20, x5",
            "    sc c20, 112(c31)", "    sd x0, 120(c31)",
            *(scalar_client.bootstrap() if scheduled else []),
            *address(20, "service_state"), "    sd x0, 0(c20)", "    sd x0, 16(c20)",
            "    li x5, 123", "    sd x5, 64(c20)"]
    after = [*address(20, "acknowledgment"),
             f"    ld x5, {8 * layout['ACK_STATUS']}(c20)"]
    if defect == "stale":
        after += [f"    li x6, {layout['STATUS_STALE']}",
                  "    bne x5, x6, scalar_join_ack_normal", "    ld x5, 0(c20)",
                  "    li x6, 3", "    li x3, 21", "    bne x5, x6, lifecycle_fail",
                  "    ld x5, 120(c31)", "    li x6, 2", "    bne x5, x6, lifecycle_fail",
                  *call("vos_join_dispatchable", ("effects",)),
                  "    bnez x10, lifecycle_fail", *address(20, "service_state"),
                  "    li x5, 1", "    sd x5, 16(c20)", "    j scalar_join_idle",
                  "scalar_join_ack_normal:", *address(20, "acknowledgment"),
                  f"    ld x5, {8 * layout['ACK_STATUS']}(c20)"]
    if defect == "incomplete":
        after += [f"    li x6, {layout['STATUS_INCOMPLETE']}",
                  "    bne x5, x6, scalar_join_not_incomplete",
                  *call("vos_join_incomplete", ("effects", "lifecycle")),
                  "    li x3, 28", "    beqz x10, lifecycle_fail",
                  *address(20, "service_state"), "    li x5, 1", "    sd x5, 16(c20)",
                  "    j scalar_join_idle", "scalar_join_not_incomplete:",
                  *address(20, "acknowledgment"), f"    ld x5, {8 * layout['ACK_STATUS']}(c20)"]
    after += ["    bnez x5, scalar_join_idle",
              f"    ld x5, {8 * layout['ACK_OPERATION']}(c20)",
              f"    li x6, {layout['OP_START']}", "    bne x5, x6, scalar_join_idle",
              "    ld x5, 120(c31)", "    beqz x5, scalar_join_first",
              "    li x6, 2", "    bne x5, x6, scalar_join_idle",
              "    ld x5, 0(c20)", "    li x6, 3", "    bne x5, x6, scalar_join_idle",
              f"    ld x5, {8 * layout['ACK_EPOCH']}(c20)", "    li x6, 2",
              "    bne x5, x6, scalar_join_idle",
              "    li x5, 3", "    j scalar_join_mark", "scalar_join_first:",
              "    ld x5, 0(c20)", "    li x6, 1", "    bne x5, x6, scalar_join_idle",
              f"    ld x5, {8 * layout['ACK_EPOCH']}(c20)",
              "    bne x5, x6, scalar_join_idle", "    li x5, 1",
              "scalar_join_mark:", "    sd x5, 120(c31)",
              *call("vos_join_dispatchable", ("effects",)),
              "    li x3, 23", "    beqz x10, lifecycle_fail",
              *call("vos_join_epoch", ("effects",)), "    li x5, 0xffffffff",
              "    li x3, 24", "    bgtu x10, x5, lifecycle_fail", "    beqz x10, lifecycle_fail",
              *address(19, "restore_context")]
    after += [f"    sc cnull, {8 * register}(c19)" for register in range(33)]
    after += ["    sd x10, 88(c19)", "    lc c20, 104(c31)", "    sc c20, 16(c19)",
              "    lc c20, 96(c31)", "    li x5, 6", "    candperm c20, c20, x5",
              "    sc c20, 80(c19)", "    lc c20, 112(c31)", "    sc c20, 256(c19)"]
    for register, location, permissions in ((12, "service_state + 64", 3),
            (13, "service_state + 72", 7), (14, str(send), 7), (15, str(pending), 7)):
        after += cap(20, location, 8, permissions)
        if register in (13, 15):
            after += ["    sd x0, 0(c20)"]
        if register == 15:
            after += ["    li x5, 3", "    candperm c20, c20, x5"]
        after += [f"    sc c20, {8 * register}(c19)"]
    after += ["    j scalar_join_install", "scalar_join_idle:", *address(19, "restore_context")]
    after += [f"    sc cnull, {8 * register}(c19)" for register in range(33)]
    after += ["    lc c20, 112(c31)", "    li x5, scalar_join_copy_idle",
              "    csetaddr c20, c20, x5", "    sc c20, 256(c19)",
              "scalar_join_install:", *address(20, "service_state"),
              "    li x5, 1", "    sd x5, 0(c20)", *address(20, "saved_clear")]
    after += ["    li x6, 33", "scalar_join_abandon_supervisor:", "    sc cnull, 0(c20)",
              "    cincoffsetimm c20, c20, 8", "    addi x6, x6, -1",
              "    bnez x6, scalar_join_abandon_supervisor", "    ld x7, 48(c31)",
              f"    li x6, {boundary}", "    add x7, x7, x6", "    sd x7, 56(c31)",
              f"    li x6, {service_slot}", "    add x6, x7, x6", "    sd x6, 48(c31)",
              "    lc c20, 16(c31)", "    sd x6, 0(c20)", "    lc c20, 24(c31)",
              "    cmove c31, c19", "scalar_join_padding_sample:", "    ld x5, 0(c20)",
              "    sub x6, x7, x5", "    addi x6, x6, -44", "    li x3, 25",
              "    bltz x6, lifecycle_fail", "    srli x8, x6, 1", "    andi x6, x6, 1",
              "    beqz x6, scalar_join_padding_even", "    nop", "scalar_join_padding_even:",
              "    beqz x8, scalar_join_restore", "scalar_join_padding_loop:", "    addi x8, x8, -1",
              "    bnez x8, scalar_join_padding_loop", "scalar_join_restore:",
              kernel_restore.emit().replace("vos_restore", "scalar_join_restore_image"),
              "scalar_join_return_supervisor:", *roots(), *address(20, "service_state"),
              "    sd x0, 0(c20)", "    j lifecycle_not_done",
              "scalar_join_ack_continue:"]
    fault = ["    csrr x5, mcause", "    li x6, 28", "    li x3, 26",
             "    bne x5, x6, lifecycle_fail", "    cspecialrw c20, mepcc, cnull",
             "    cgetaddr x5, c20"]
    if interrupted:
        fault += ["    ld x7, 120(c31)", "    li x6, 1", "    bne x7, x6, scalar_join_terminal",
                  "    li x6, vos_copy_partition_interrupted", "    bne x5, x6, lifecycle_fail",
                  *(["    call scalar_client_dispatch"] if scheduled else []),
                  *address(20, "service_state"), "    li x5, 124", "    sd x5, 64(c20)",
                  "    j scalar_join_recover", "scalar_join_terminal:"]
    fault += ["    li x6, vos_copy_partition_fault",
             "    bne x5, x6, lifecycle_fail", "    ld x5, 120(c31)", "    li x6, 1",
             "    bne x5, x6, scalar_join_second_fault", "scalar_join_recover:",
             "    li x5, 2", "    sd x5, 120(c31)",
             "    j scalar_join_return_supervisor", "scalar_join_second_fault:", "    li x6, 3",
             "    bne x5, x6, lifecycle_fail",
             *(["    call scalar_client_dispatch"] if scheduled else []),
             "    li x5, 4", "    sd x5, 120(c31)",
             "    j lifecycle_finish_check"]
    # The first RETIRE reaction has the initial START receipt's old clock.
    # Withhold its publication once; the next real timer refreshes that clock.
    # This executes the repeated-ACK1 case after the first completed copy fault.
    publish_lines = [f"    ld x5, {8 * layout['REQ_OPERATION']}(c12)",
        f"    li x6, {layout['OP_RETIRE']}", "    bne x5, x6, scalar_join_cut_done",
        f"    ld x5, {8 * layout['ACK_NOW']}(c11)", f"    li x6, {boundary}",
        "    bltu x5, x6, supervisor_poll_return", "scalar_join_cut_done:"]
    if generated_manifest:
        # The production policy's short delay supplies no waiting boundary.
        # Its initial unpublished request supplies the empty control instead.
        publish_lines = []
    if defect == "stale":
        publish_lines += [f"    ld x5, {8 * layout['REQ_EPOCH']}(c12)", "    li x6, 1",
             "    bleu x5, x6, scalar_join_publish_current",
             f"    ld x6, {8 * layout['REQ_OPERATION']}(c12)", f"    li x7, {layout['OP_START']}",
             "    bne x6, x7, scalar_join_publish_current", "    addi x5, x5, -1",
             f"    sd x5, {8 * layout['REQ_EPOCH']}(c12)", "scalar_join_publish_current:"]
    timer = [*address(20, "service_state"), "    ld x5, 0(c20)",
             "    beqz x5, scalar_join_timer_supervisor"]
    if scheduled:
        # Two more periods in the last service row. Each timer takes a
        # stable queue snapshot and restores the interrupted register image.
        timer += ["    ld x5, 120(c31)", "    li x6, 3", "    bne x5, x6, scalar_join_timer_idle",
                  "    lc c20, 24(c31)", "scalar_visit_clock:", "    ld x5, 0(c20)",
                  "    lc c20, 96(c31)", "    fence rw, rw",
                  "scalar_visit_produced:", "    lbu x5, 0(c20)",
                  "scalar_visit_consumed:", "    lbu x6, 1(c20)",
                  "scalar_visit_armed:", "    lwu x7, 4(c20)",
                  "scalar_visit_generation:", "    lwu x8, 8(c20)",
                  "    fence rw, rw", *address(20, "service_state"),
                  "    lbu x5, 65(c20)", "    addi x5, x5, 1", "    sb x5, 65(c20)",
                  "    ld x6, 48(c31)", f"    li x7, {service_slot}",
                  "    add x6, x6, x7", "    sd x6, 48(c31)", "    lc c20, 16(c31)",
                  "scalar_visit_deadline:", "    sd x6, 0(c20)",
                  "    call scalar_client_dispatch",
                  *address(31, "saved_clear"), "    j vos_restore_setup",
                  "scalar_join_timer_idle:"]
    timer += ["    ld x5, 16(c20)", "    bnez x5, lifecycle_control_pass",
              "    j scalar_join_return_supervisor", "scalar_join_timer_supervisor:"]
    service = "\n".join([".align 16", "scalar_join_copy_code:", cd.normalize(copy),
             copy_target.adapter(root), copy_notification.adapter(root),
             copy_partition.entry(root, interrupt_submission=interrupted, timed_visits=scheduled),
             "scalar_join_copy_entry:", "    cspecialrw c5, pcc, cnull",
             "scalar_join_copy_base:", "    cgetbase x6, c5", "    li x7, scalar_join_copy_code",
             "    bne x6, x7, vos_copy_partition_failed_fault", "    j vos_copy_partition_entry",
             "scalar_join_copy_idle:", "    wfi", "    j scalar_join_copy_idle",
             "scalar_join_copy_code_end:"])
    if scheduled and client is not None:
        service += scalar_client.code(client)
    return lifecycle_target.source(kernel, supervisor, windows, bitmap, boundary,
        defect=defect if defect in {"incomplete", "manifest-write"} else "none",
        owned_bytes=copy_partition.OWNED_BYTES, initial_empty=generated_manifest,
        image_manifest=image_manifest, initial_epoch=1,
        service_text=service, service_data=scalar_client.DATA if scheduled else "",
        init_extra="\n".join(init), after_ack="\n".join(after),
        retire_extra="\n".join(["    lc c20, 96(c31)", copy_partition.clear_span("scalar_join")]),
        fault_handler="" if defect == "manifest-write" else "\n".join(fault),
        supervisor_publish_extra="\n".join(publish_lines),
        timer_extra="\n".join(timer),
        kernel_tail="\n".join(scalar_client.dispatch()) if scheduled else "",
        dispatch_handler="\n".join([*roots(), "    ld x5, 120(c31)", "    li x6, 4",
                                      "    li x3, 27", "    bne x5, x6, lifecycle_fail"]))


class _Recovery:
    """Observe the [first ring slot](../../components/copy-service/include/vos_copy_service.h) on both entries."""

    def __init__(self, symbols: dict[str, int], send: int) -> None:
        self.s = symbols
        self.send = send
        self.destination = symbols["service_state"] + 72
        self.events: list[tuple[int, str, int]] = []

    def write(self, order: int, pc: int, effect: tuple[int, ...], ring: bytearray) -> None:
        if not self.s["scalar_join_copy_code"] <= pc < self.s["scalar_join_copy_code_end"]:
            return
        address, width, tag, value = effect
        offset = address - self.s["lifecycle_owned_span"]
        if offset < 2 and offset + width > 0:
            if (width, tag, offset) not in ((1, 0, 0), (1, 0, 1)):
                self.events.append((order, "invalid-index", value))
            elif not value:
                self.events.append((order, "reset-index", offset))
            elif (offset == 0 and self.s["vos_copy_submit"] <= pc < self.s["vos_copy_submit_return"]
                  and ring[1] == 0 and int.from_bytes(ring[4:8], "little") == 1
                  and int.from_bytes(ring[16:20], "little") == 2
                  and int.from_bytes(ring[24:28], "little") == 1
                  and int.from_bytes(ring[28:32], "little") == 7
                  and int.from_bytes(ring[32:40], "little") == 1 and value == 1):
                self.events.append((order, "publish-request-7", ring[40]))
            elif (offset == 1 and self.s["vos_copy_take"] <= pc < self.s["vos_copy_take_return"]
                  and value == 1 and ring[0] == 1):
                self.events.append((order, "terminal", value))
            else:
                self.events.append((order, "invalid-publication", value))
        elif offset < 12 and offset + width > 8:
            name = "generation" if (offset, width, tag) == (8, 4, 0) else "invalid-generation"
            self.events.append((order, name, value))
        elif address < self.destination + 8 and address + width > self.destination:
            name = "payload" if (address, width, tag) == (self.destination, 1, 0) else "invalid-payload"
            self.events.append((order, name, value))
        elif address == self.send:
            name = "notify" if pc == self.s["vos_copy_notify_store"] and (width, tag) == (8, 0) else "invalid-notify"
            self.events.append((order, name, value))

    def valid(self, wire: WireTrace) -> bool:
        expected = [
            ("entry", 1), ("reset-index", 0), ("reset-index", 1), ("generation", 1),
            ("publish-request-7", 123), ("fault", 28),
            ("entry", 2), ("reset-index", 0), ("reset-index", 1), ("generation", 2),
            ("publish-request-7", 124), ("notify", 1), ("payload", 124), ("terminal", 1),
            ("read-result", 124), ("fault", 28)]
        if [(event, value) for _, event, value in self.events] != expected:
            return False
        orders = [order for order, _, _ in self.events]
        if orders != sorted(set(orders)) or len(wire.requests) != 3 or len(wire.acknowledgments) != 3:
            return False
        start, retire, restart = wire.requests
        first, retired, fresh = wire.acknowledgments
        return (first.words[:4] == (1, 0, 2, 1) and retired.words[:4] == (2, 0, 1, 2)
                and fresh.words[:4] == (3, 0, 2, 2)
                and start.trace_order < first.trace_order < orders[0]
                and orders[5] < retire.trace_order < retired.trace_order
                < restart.trace_order < fresh.trace_order < orders[6])


class _TimedVisits:
    """Require two actual timer visits between restart and the first fresh reply."""

    def __init__(self, symbols: dict[str, int], windows: tuple[int, int]) -> None:
        self.points = {symbols[f"vos_copy_partition_{stage}_{role}"]: f"{role}-{stage}"
                       for stage in ("empty", "live") for role in ("wait", "resume")}
        self.dispatch = symbols["vos_restore_dispatch"]
        ring = symbols["lifecycle_owned_span"]
        self.loads = {symbols["scalar_visit_" + name]: (name, address, width)
                      for name, address, width in (("clock", windows[1], 8), ("produced", ring, 1),
                                                   ("consumed", ring + 1, 1), ("armed", ring + 4, 4),
                                                   ("generation", ring + 8, 4))}
        self.timer_store = symbols["scalar_visit_deadline"]
        self.timer = windows[0]
        self.saved: dict[int, tuple[int, int]] | None = None
        self.restored = False
        self.events: list[tuple[int, str, int]] = []

    def instruction(self, order: int, pc: int, previous: int, registers: dict[int, tuple[int, int]]) -> None:
        if previous == self.dispatch:
            self.restored = self.saved == registers
        if pc not in self.points:
            return
        role = self.points[pc]
        if role.startswith("wait"):
            self.saved = registers.copy()
            self.restored = False
            self.events.append((order, role, 1))
        else:
            self.events.append((order, role, int(self.restored)))
            self.saved = None

    def effect(self, order: int, kind: str, pc: int, fields: tuple[int, ...]) -> None:
        if kind == "T" and self.saved is not None:
            self.events.append((order, "timer", int(fields == (1, 7))))
        elif kind == "R" and pc in self.loads:
            name, address, width = self.loads[pc]
            self.events.append((order, name, fields[3] if fields[:3] == (address, width, 0) else -1))
        elif kind == "W" and fields[0] < self.timer + 8 and fields[0] + fields[1] > self.timer:
            valid = pc == self.timer_store and fields[:3] == (self.timer, 8, 0)
            self.events.append((order, "deadline", fields[3] if valid else -1))

    def valid(self, recovery: _Recovery, deadline: int, period: int) -> bool:
        if len(self.events) != 18 or period <= 0:
            return False
        delays = []
        for index, name in enumerate(("empty", "live")):
            rows = self.events[9 * index:9 * (index + 1)]
            orders = [order for order, _, _ in rows]
            # The interrupt follows the retired wait in the same commit record.
            if orders[0] > orders[1] or orders[1:] != sorted(set(orders[1:])):
                return False
            sample = rows[2][2]
            delays.append(sample - deadline)
            deadline += period
            if [(event, value) for _, event, value in rows] != [
                (f"wait-{name}", 1), ("timer", 1), ("clock", sample), ("produced", index),
                ("consumed", 0), ("armed", 0), ("generation", 2),
                ("deadline", deadline), (f"resume-{name}", 1),
            ]:
                return False
        observed = {event: order for order, event, _ in recovery.events}
        return (0 <= delays[0] == delays[1] < period
                and observed.get("generation", -1) > 0
                and observed["generation"] < self.events[0][0] < self.events[8][0]
                < observed.get("publish-request-7", -1) < self.events[9][0] < self.events[-1][0]
                < observed.get("notify", -1))


class _ScalarJoinObserver:
    """Single-pass stateful observer combining monitor and wire-trace decoding."""

    def __init__(self, symbols: dict[str, int], windows: tuple[int, int],
                 bitmap: tuple[int, int], bound: dict[str, object], defect: str,
                 expected_manifest: bytes | None = None, loaded_manifest: bytes | None = None) -> None:
        self.symbols = symbols
        self.windows = windows
        self.bitmap = bitmap
        self.bound = bound
        self.defect = defect
        self.pc = 0
        self.previous_pc = 0
        self.order = 0
        self.registers: dict[int, tuple[int, int]] = dict.fromkeys(range(32), (0, 0))
        self.owned = bytearray(copy_partition.OWNED_BYTES)
        self.acknowledgment = bytearray(256)
        self.tagged: set[int] = set()
        self.slots: dict[int, tuple[int, int]] = {}
        self.manifest = (lifecycle_target.ManifestTrace(symbols, expected_manifest, loaded_manifest)
                         if expected_manifest is not None else None)
        self.entries: list[int] = []
        self.faults: list[tuple[int, tuple[int, ...]]] = []
        self.scrubs: list[bool] = []
        self.retire_clean: list[bool] = []
        self.releases: list[dict[str, object]] = []
        self.resets: list[CopyReset] = []
        self.reset_ends = 0
        self.retire_finishes: list[int] = []
        self.bitmap_writes: list[int] = []
        self.old_tags: list[int] = []
        self.fresh_tags: list[int] = []
        self.copy_bases: list[int] = []
        self.bitmap_effects: list[tuple[int, str, int]] = []
        self.bitmap_reads = {symbols["lifecycle_bitmap_before_publish"]: "before",
                             symbols["lifecycle_bitmap_readback"]: "readback"}
        self.old_mask = bitmap[1] * ((1 << lifecycle_target.GRANTS_PER_GENERATION) - 1)
        self.generations: list[tuple[int, int]] = []
        self.payloads: list[int] = []
        self.notifications: list[int] = []
        self.saved_captures: list[bool] = []
        self.fresh_images: list[bool] = []
        self.save_expected: dict[int, tuple[int, int]] | None = None
        self.checks: dict[int, tuple[int, list[int]]] = {}
        for reg, name, extent, perm in ((20, "supervisor_text_base", 65536, 0x1cb),
                (2, "supervisor_stack", lifecycle_target.STACK, 0xfe),
                (10, "supervisor_manifest", lifecycle_target.MANIFEST_SLOT, 3),
                (11, "acknowledgment", 256, 3),
                (12, "request", 512, 7)):
            for suffix, expected in (("tag", 1), ("base", symbols[name]),
                                     ("length", extent), ("permissions", perm)):
                self.checks[symbols[f"supervisor_cap_{reg}_{suffix}"]] = (expected, [])
        self.send, _, _ = copy_notification.layout(Path(cast(str, bound["root"])))
        self.recovery = _Recovery(symbols, self.send) if defect in ("interrupted", "scheduled") else None
        self.visits = _TimedVisits(symbols, windows) if defect == "scheduled" else None
        self.client = scalar_client.Observation(symbols) if defect == "scheduled" else None
        self.expected_slots = {symbols[name] + offset for name in ("saved_clear", "restore_context")
                               for offset in range(0, 264, 8)}
        self.mepcc: tuple[int, ...] | None = None
        self.sample: tuple[int, int] | None = None
        self.release: int | None = None
        self.work_start: int | None = None
        self.work_steps: list[int] = []
        self.ack_zero: list[bool] = []
        self.ack_fences: list[bool] = []
        self.empty_boundaries: list[int] = []
        self.initial_empty = False
        self.request_fences: list[bool] = []
        self.refreshed_initial: list[tuple[int, int]] = []
        self.idle_images: list[bool] = []
        self.consumer_rows: list[bool] = []
        self.idle_traps: list[int] = []
        self.refusal_order: int | None = None
        self.last_trap: tuple[int, ...] | None = None
        self.tenant = 0
        self.table: list[tuple[str, int, int]] = []
        self.programmed_deadline: int | None = None
        self.phase = 0
        self.no_ecall = True
        self.confined = True

        # Inline wire_trace state
        self.wt_req_addr = symbols["request"]
        self.wt_ack_addr = symbols["acknowledgment"]
        self.wt_req_buf = bytearray(64 * 8)
        self.wt_ack_buf = bytearray(32 * 8)
        self.wt_requests: list[Publication] = []
        self.wt_acks: list[Publication] = []
        self.wt_reads: list[int] = []
        self.wt_reaction = 0
        self.wt_last_ack = 0
        self.wt_req_reactions: dict[int, int] = {}

        # Hoisted symbol addresses
        self.sym_timer_entry = symbols["lifecycle_timer_entry"]
        self.sym_trap_save_begin = symbols["lifecycle_trap_save_begin"]
        self.sym_trap_save_end = symbols["lifecycle_trap_save_end"]
        self.sym_trap_scrub_end = symbols["lifecycle_trap_scrub_end"]
        self.sym_supervisor_entry = symbols["supervisor_entry"]
        self.sym_supervisor_text_base = symbols["supervisor_text_base"]
        self.sym_supervisor_text_end = symbols["supervisor_text_end"]
        self.sym_vos_restore_dispatch = symbols["vos_restore_dispatch"]
        self.sym_copy_entry = symbols["scalar_join_copy_entry"]
        self.sym_copy_idle = symbols["scalar_join_copy_idle"]
        self.sym_copy_restore_dispatch = symbols["scalar_join_restore_image_dispatch"]
        self.sym_prepare = symbols["k_vos_kernel_lifecycle_prepare"]
        self.sym_clear_begin = symbols["scalar_join_clear_begin"]
        self.sym_clear_word = symbols["scalar_join_clear_word"]
        self.sym_clear_end = symbols["scalar_join_clear_end"]
        self.sym_retire_finish = symbols["k_vos_kernel_lifecycle_retire_finish"]
        self.sym_saved_clear = symbols["saved_clear"]
        self.sym_owned_span = symbols["lifecycle_owned_span"]
        self.sym_copy_base = symbols["scalar_join_copy_base"]
        self.sym_old_root_tag = symbols["lifecycle_old_root_tag"]
        self.sym_fresh_root_tag = symbols["lifecycle_fresh_root_tag"]
        self.sym_padding_lifecycle = symbols["lifecycle_padding_sample"]
        self.sym_padding_scalar = symbols["scalar_join_padding_sample"]
        self.sym_kernel_priv_56 = symbols["kernel_private"] + 56
        self.sym_kernel_priv_120 = symbols["kernel_private"] + 120
        self.sym_service_state = symbols["service_state"]
        self.sym_service_state_72 = symbols["service_state"] + 72
        self.sym_bitmap_publish = symbols["lifecycle_bitmap_publish"]
        self.sym_supervisor_stack = symbols["supervisor_stack"]
        self.sym_ack_publish = symbols["lifecycle_ack_publish"]
        self.sym_supervisor_publish = symbols["supervisor_publish"]
        self.sym_copy_code = symbols["scalar_join_copy_code"]
        self.mepcc_scr = dialect.SCRS["mepcc"]

    def feed(self, raw: str) -> None:
        parsed = trace.parse_commit_line(raw, strip_leading=True)
        if parsed is None:
            return
        kind, parsed_order, fields, _ = parsed
        manifest = self.manifest
        if self.visits is not None and len(self.generations) == 2 and kind in ("R", "W", "T"):
            if kind == "T" and self.visits.saved is not None:
                self.visits.saved = self.registers.copy()
            self.visits.effect(self.order, kind, self.pc, fields)
        if kind == "I":
            self.previous_pc, self.pc = self.pc, fields[0]
            pc = self.pc
            order = parsed_order if parsed_order is not None else 0
            self.order = order
            if self.client is not None and (pc == self.client.entry or pc == self.client.resume):
                self.client.transition(order, pc, self.previous_pc, self.registers)
            if self.visits is not None and self.phase == 3:
                self.visits.instruction(order, pc, self.previous_pc, self.registers)
            self.no_ecall &= fields[1] != 0x73
            if manifest is not None:
                manifest.instruction(pc, fields[1])
            if pc == self.sym_timer_entry:
                self.work_start = order
            if pc == self.sym_trap_save_begin:
                regs = self.registers
                save_expected = {self.sym_saved_clear + 8 * r: regs[r] for r in range(32)}
                if self.mepcc is not None:
                    save_expected[self.sym_saved_clear + 256] = (self.mepcc[0], self.mepcc[1])
                self.save_expected = save_expected
            if pc == self.sym_trap_save_end:
                save_expected = self.save_expected
                slots = self.slots
                self.saved_captures.append(
                    save_expected is not None and len(save_expected) == 33 and
                    all(slots.get(address) == value for address, value in save_expected.items()))
            if pc == self.sym_trap_scrub_end:
                regs = self.registers
                self.scrubs.append(all(regs[r] == (0, 0) for r in range(1, 31)))
            if pc == self.sym_supervisor_entry:
                self.entries.append(order)
                self.wt_reaction += 1
                allowed = {2, 10, 11, 12}
                self.fresh_images.append(
                    self.previous_pc == self.sym_vos_restore_dispatch and
                    all(tag == int(r in allowed) and (r in allowed or r == 13 or value == 0)
                        for r, (tag, value) in self.registers.items() if r))
            if pc == self.sym_copy_entry:
                self.generations.append(self.registers[11])
                if self.recovery is not None:
                    self.recovery.events.append((order, "entry", self.registers[11][1]))
                allowed = {2, 10, 12, 13, 14, 15}
                self.fresh_images.append(
                    self.previous_pc == self.sym_copy_restore_dispatch and
                    all(tag == int(r in allowed) and (r in allowed or r == 11 or value == 0)
                        for r, (tag, value) in self.registers.items() if r))
            idle_entry = (pc == self.sym_copy_idle and
                          self.previous_pc == self.sym_copy_restore_dispatch)
            if idle_entry:
                self.idle_images.append(all(value == (0, 0) for r, value in self.registers.items() if r))
            if ((pc == self.sym_supervisor_entry or pc == self.sym_copy_entry or idle_entry)
                    and self.sample is not None):
                role = "supervisor" if pc == self.sym_supervisor_entry else "copy"
                table = self.table
                releases = self.releases
                expected_role, expected_release, expected_deadline = (
                    table[len(releases)] if len(releases) < len(table) else ("exhausted", -1, -1))
                releases.append({"expected": expected_release, "written": self.release,
                                 "observed": self.sample[1] + order - self.sample[0],
                                 "kind": role, "expected_kind": expected_role, "idle": idle_entry,
                                 "deadline": self.programmed_deadline, "expected_deadline": expected_deadline})
                self.sample = None
            if pc == self.sym_prepare:
                self.consumer_rows.append(self.tenant == 0 and self.last_trap == (1, 7))
            if pc == self.sym_clear_begin:
                self.resets.append(CopyReset(self.sym_owned_span, order, order))
            if pc == self.sym_clear_end:
                self.reset_ends += 1
                if self.resets:
                    self.resets[-1].end_order = order
            if pc == self.sym_retire_finish:
                self.retire_finishes.append(order)
                slots = self.slots
                self.retire_clean.append(
                    self.mepcc == (0, 0) and set(slots) == self.expected_slots and
                    all(value == (0, 0) for value in slots.values()) and
                    not any(self.owned) and not self.tagged)
        elif kind == "X":
            self.registers[fields[0]] = (fields[1], fields[2])
            pc = self.pc
            if pc in self.checks and fields[0] == 5:
                self.checks[pc][1].append(fields[2])
            if pc == self.sym_copy_base and fields[0] == 6:
                self.copy_bases.append(fields[2])
            if pc == self.sym_old_root_tag and fields[0] == 5:
                self.old_tags.append(fields[2])
            if pc == self.sym_fresh_root_tag and fields[0] == 5:
                self.fresh_tags.append(fields[2])
        elif kind == "S":
            if fields[0] == self.mepcc_scr:
                self.mepcc = fields[1:]
        elif kind == "T":
            self.last_trap = fields
            if manifest is not None:
                manifest.end_reaction()
            if fields[0] == 0:
                self.faults.append((self.pc, fields))
                if self.recovery is not None:
                    self.recovery.events.append((self.order, "fault", fields[1]))
            elif self.tenant == 1 and self.sym_copy_idle <= self.pc <= self.sym_copy_idle + 4:
                self.idle_traps.append(self.order)
        elif kind == "R":
            if self.recovery is not None and self.pc == self.symbols["vos_copy_partition_read_result"]:
                value = fields[3] if fields[:3] == (self.sym_service_state_72, 1, 0) else -1
                self.recovery.events.append((self.order, "read-result", value))
            if manifest is not None:
                manifest.read(*fields)
            pc = self.pc
            order = self.order
            if pc in self.bitmap_reads:
                bkind = self.bitmap_reads[pc] if fields[:3] == (self.bitmap[0], 8, 0) else "invalid"
                self.bitmap_effects.append((order, bkind, fields[3]))
            if (pc == self.sym_padding_lifecycle or pc == self.sym_padding_scalar) and fields[0] == self.windows[1]:
                self.sample = (order, fields[3])
                if self.work_start is not None:
                    self.work_steps.append(order - self.work_start + 44)
            address, width, tag, value = fields
            if (address == self.wt_ack_addr and width == 8 and not tag and value != 0
                    and self.sym_supervisor_entry <= pc < self.sym_supervisor_text_end
                    and value in self.wt_req_reactions and self.wt_reaction > self.wt_req_reactions[value]
                    and value not in self.wt_reads):
                self.wt_reads.append(value)
        elif kind == "W":
            address, width, tag, value = fields
            pc = self.pc
            order = self.order
            if self.resets and self.resets[-1].end_order is None:
                self.resets[-1].store(order, pc == self.sym_clear_word, fields)
            if manifest is not None:
                manifest.write(address, width, tag, value)
            if address == self.sym_kernel_priv_56:
                self.release = value
            if address == self.sym_kernel_priv_120:
                self.phase = value
            if address == self.sym_service_state:
                self.tenant = value
            if address == self.windows[0]:
                self.programmed_deadline = value
                if not self.table:
                    self.table = table_rows(value, cast(int, self.bound["padded_boundary_steps"]),
                                            cast(int, self.bound["copy_slot_steps"]))
            bmp0 = self.bitmap[0]
            if address < bmp0 + 8 and bmp0 < address + width:
                self.bitmap_writes.append(value)
                if pc == self.sym_bitmap_publish and (address, width, tag) == (bmp0, 8, 0):
                    self.bitmap_effects.append((order, "publish", value))
            if address == self.send and value == 1:
                self.notifications.append(order)
            if address == self.sym_service_state_72 and width == 1 and value == (124 if self.recovery else 123):
                self.payloads.append(order)
            if self.recovery is not None:
                self.recovery.write(order, pc, fields, self.owned)
            if self.client is not None:
                self.client.write(order, pc, fields)
            if self.sym_supervisor_text_base <= pc < self.sym_supervisor_text_end:
                self.confined &= (
                    (self.wt_req_addr <= address and address + width <= self.wt_req_addr + 512) or
                    (self.sym_supervisor_stack <= address and address + width <= self.sym_supervisor_stack + lifecycle_target.STACK))
            if address in self.expected_slots and width == 8:
                self.slots[address] = (tag, value)
            off = address - self.wt_ack_addr
            if off >= 0 and off + width <= 256:
                raw_bytes = value.to_bytes(width, "little")
                self.acknowledgment[off:off + width] = raw_bytes
                if not tag:
                    self.wt_ack_buf[off:off + width] = raw_bytes
            elif not tag:
                req_off = address - self.wt_req_addr
                if req_off >= 0 and req_off + width <= 512:
                    self.wt_req_buf[req_off:req_off + width] = value.to_bytes(width, "little")
            if (address == self.wt_ack_addr and width == 8 and value == 0 and
                    self.previous_pc == self.sym_ack_publish):
                self.initial_empty = True
            off_owned = address - self.sym_owned_span
            if off_owned >= 0 and off_owned + width <= len(self.owned):
                self.owned[off_owned:off_owned + width] = value.to_bytes(width, "little")
                for slot in range(off_owned // 8, (off_owned + width - 1) // 8 + 1):
                    self.tagged.discard(slot)
                if tag:
                    self.tagged.add(off_owned // 8)
            if address == self.wt_ack_addr and width == 8 and value != 0:
                self.ack_fences.append(self.previous_pc == self.sym_ack_publish)
                if value == 2:
                    self.ack_zero.append(not any(self.owned) and not self.tagged)
                self.empty_boundaries.append(value)
                if value == 1:
                    self.refreshed_initial.append((int.from_bytes(self.acknowledgment[80:88], "little"), self.phase))
                if int.from_bytes(self.acknowledgment[8:16], "little") in (2, 3):
                    self.refusal_order = order
            if address == self.wt_req_addr and width == 8 and value != 0:
                self.request_fences.append(self.previous_pc == self.sym_supervisor_publish)
            if not tag and width == 8 and value != 0:
                if address == self.wt_req_addr:
                    buf = self.wt_req_buf
                    words = tuple(int.from_bytes(buf[i:i + 8], "little") for i in range(0, 64 * 8, 8))
                    self.wt_requests.append(Publication(order, self.wt_reaction, pc, words))
                    self.wt_req_reactions[value] = self.wt_reaction
                elif address == self.wt_ack_addr and value != self.wt_last_ack:
                    buf = self.wt_ack_buf
                    words = tuple(int.from_bytes(buf[i:i + 8], "little") for i in range(0, 32 * 8, 8))
                    self.wt_acks.append(Publication(order, self.wt_reaction, pc, words))
                    self.wt_last_ack = value

    def finish(self) -> dict[str, object]:
        wire = WireTrace(tuple(self.wt_requests), tuple(self.wt_acks), tuple(self.wt_reads))
        expected_entries = 2 if self.defect == "none" or self.recovery is not None else 1
        reqs = [list(item.words[:6]) for item in wire.requests]
        acks = [list(item.words[:12]) for item in wire.acknowledgments]
        manifest = self.manifest
        if self.defect == "manifest-write":
            facts = {
                "actual_supervisor_cap_checks": bool(self.entries) and all(
                    len(values) == len(self.entries) and all(value == expected for value in values)
                    for expected, values in self.checks.values()),
                "supervisor_stores_confined": self.confined,
                "no_extra_syscall": self.no_ecall,
                "manifest_write_fault_at_named_instruction":
                    self.faults == [(self.symbols["supervisor_permission_control"], (0, 28))],
                "fault_precedes_requests_and_copy": not reqs and not acks and not self.payloads and
                    not self.notifications and not self.generations and not self.bitmap_writes,
            }
            if manifest is not None:
                facts.update(manifest.facts(require_reads=False))
            else:
                facts["exact_generated_manifest_in_target"] = False
            return {"ok": all(facts.values()), "facts": facts, "requests": reqs, "acknowledgments": acks}
        expected_faults = [(self.symbols["vos_copy_partition_fault"], (0, 28))] * expected_entries
        if self.recovery is not None:
            expected_faults[0] = (self.symbols["vos_copy_partition_interrupted"], (0, 28))
        facts = {
            "actual_copy_payload_notification": len(self.payloads) == len(self.notifications) == (
                1 if self.recovery is not None else expected_entries),
            "fresh_copy_generations": self.generations == [(0, n) for n in range(1, expected_entries + 1)],
            "exact_copy_pcc_base": self.copy_bases == [self.sym_copy_code] * expected_entries,
            "completed_copy_faults": self.faults == expected_faults,
            "all_resident_scrubs": bool(self.scrubs) and all(self.scrubs),
            "all_33_trap_words_and_tags_saved": bool(self.saved_captures) and all(self.saved_captures),
            "fresh_images_exclude_undeclared_roots": bool(self.fresh_images) and all(self.fresh_images),
            "save_restore_mepcc_before_completion": self.retire_clean == [True],
            "whole_owned_zero_at_ack": bool(self.ack_zero) and all(self.ack_zero),
            "actual_supervisor_cap_checks": bool(self.entries) and all(
                len(values) == len(self.entries) and all(value == expected for value in values)
                for expected, values in self.checks.values()),
            "supervisor_stores_confined": self.confined,
            "no_extra_syscall": self.no_ecall,
            "ack_sequence_last_fences": bool(self.ack_fences) and all(self.ack_fences),
            "request_sequence_last_fences": bool(self.request_fences) and all(self.request_fences),
            "ack_consumed_in_later_reaction": set(wire.later_reads) >= ({1, 2} if self.defect != "incomplete" else {1}),
            "fixed_table_releases": bool(self.releases) and all(
                item["expected"] == item["observed"] == item["written"] and
                item["kind"] == item["expected_kind"] and item["deadline"] == item["expected_deadline"]
                for item in self.releases),
            "idle_copy_zero_authority": bool(self.idle_images) and all(self.idle_images),
            "only_supervisor_rows_consume_requests": bool(self.consumer_rows) and all(self.consumer_rows),
            "source_work_account": bool(self.work_steps) and max(self.work_steps) <= cast(int, self.bound["longest_path_steps"]),
            "bitmap_old_and_fresh": self.bitmap_writes == [self.old_mask] and self.old_tags == [0] and self.fresh_tags == [1],
        }
        if manifest is None:
            facts["refreshed_start_ack_does_not_redispatch"] = (
                len(self.refreshed_initial) == 2 and
                self.refreshed_initial[0][0] < cast(int, self.bound["padded_boundary_steps"]) <= self.refreshed_initial[1][0] and
                self.refreshed_initial[1][1] == 2)
        else:
            facts["start_ack_does_not_redispatch"] = len(self.refreshed_initial) == 1
        if self.defect == "incomplete":
            facts["incomplete_refusal"] = len(acks) == 2 and acks[-1][0:2] == [2, 3] and self.phase == 2
        else:
            facts["actual_start_retire_start"] = [r[:2] for r in reqs] == [[1, 2], [2, 1], [3, 2]]
            facts["empty_and_occupied_boundaries"] = (self.initial_empty if manifest is not None else
                                                      self.empty_boundaries.count(2) >= 2)
            facts["fresh_epoch_or_stale_refusal"] = (
                len(acks) == 3 and acks[-1][0:2] == [3, 2 if self.defect == "stale" else 0] and acks[-1][3] == 2)
            facts["final_copy_state"] = self.phase == (2 if self.defect == "stale" else 4)
        if self.recovery is not None:
            facts["interrupted_publication_and_fresh_result"] = self.recovery.valid(wire)
            if self.visits is not None:
                facts["scheduled_queue_visits"] = (
                    bool(self.releases) and self.releases[-1]["kind"] == "copy"
                    and self.visits.valid(self.recovery, cast(int, self.releases[-1]["expected_deadline"]),
                                          cast(int, self.bound["copy_slot_steps"])))
                facts["separate_client_recovery"] = (
                    self.client is not None and len(wire.requests) == 3
                    and self.client.valid(self.recovery.events, self.visits.events, wire.requests[1].trace_order))
        elif self.defect != "none":
            facts["refusal_preserves_next_idle_copy_row"] = (
                bool(self.releases) and self.releases[-1]["idle"] is True and bool(self.idle_traps) and
                self.refusal_order is not None and self.idle_traps[-1] > self.refusal_order)
        if manifest is not None:
            facts.update(manifest.facts(require_reads=True))
        retirement_finding = None
        try:
            retirements = retirement_acknowledgments(
                wire, self.bitmap_effects, self.old_mask,
                supervisor_context.layout(Path(cast(str, self.bound["root"]))))
        except ValueError as error:
            retirements = []
            retirement_finding = str(error)
        facts["retirement_publication_and_ack_linked"] = (
            retirement_finding is None and len(retirements) == 1
            and retirements[0]["status"] == ("INCOMPLETE" if self.defect == "incomplete" else "OK")
            and sum(kind == "publish" for _, kind, _ in self.bitmap_effects) == len(self.bitmap_writes))
        copy_reset = (self.resets[0].report(retirements[0], self.retire_finishes[0])
                      if facts["retirement_publication_and_ack_linked"] and len(self.resets) == len(self.retire_finishes) == self.reset_ends == 1
                      else None)
        facts["all_owned_words_and_tags_cleared"] = copy_reset is not None
        return {"ok": all(facts.values()), "facts": facts, "requests": reqs, "acknowledgments": acks,
                "later_ack_reads": wire.later_reads, "release_instants": self.releases, "handler_steps": self.work_steps,
                "retirement_acknowledgments": retirements, "retirement_finding": retirement_finding,
                "copy_reset": copy_reset,
                "scheduled_queue_visits": self.visits.events if self.visits is not None else None,
                "client_results": self.client.events if self.client is not None else None,
                "copy_recovery_events": self.recovery.events if self.recovery is not None else None}


def observations(log: Path, symbols: dict[str, int], windows: tuple[int, int],
                 bitmap: tuple[int, int], bound: dict[str, object], defect: str,
                 expected_manifest: bytes | None = None) -> dict[str, object]:
    """One streaming pass over actual registers, wire cells and complete storage."""
    observer = _ScalarJoinObserver(symbols, windows, bitmap, bound, defect, expected_manifest)
    feed = observer.feed
    with log.open(encoding="utf-8", buffering=1024 * 1024) as lines:
        for raw in lines:
            feed(raw)
    return observer.finish()


@dataclass(frozen=True)
class TargetCase:
    simulator: Path
    profile: Path
    out: Path
    name: str
    symbols: dict[str, int]
    windows: tuple[int, int]
    bitmap: tuple[int, int]
    bound: dict[str, object]
    instruction_limit: int
    timeout: int
    expected_manifest: bytes | None = None
    manifest_binding: dict[str, object] | None = None
    assembly_sha256: str | None = None


def execute_case(case: TargetCase) -> dict[str, object]:
    """Independent process, image, log and observer; no shared writes."""
    elf = case.out / f"{case.name}.elf"
    source = case.out / f"{case.name}.s"
    assembly, installed = source.read_bytes(), elf.read_bytes()
    loaded = None
    if case.manifest_binding is not None:
        if (case.expected_manifest is None
                or case.manifest_binding["image_sha256"] != receipts.digest_bytes(installed)
                or case.manifest_binding["expected_manifest_sha256"] != receipts.digest_bytes(case.expected_manifest)
                or case.assembly_sha256 != receipts.digest_bytes(assembly)):
            raise ValueError("bound scalar assembly, manifest or ELF changed before launch")
        loaded = case.expected_manifest
    grants = None
    if case.name in ("none", "interrupted", "scheduled"):
        grants = scalar_wiring.verify(Path(cast(str, case.bound["root"])),
                                      assembly.decode("utf-8"), installed, manifest=loaded)
    log = case.out / f"{case.name}.trace"
    console = case.out / f"{case.name}.console"
    members = [{"id": member, "entry": f"{case.symbols[label]:#x}"} for member, label in (
        ("kernel", "_start"), ("supervisor", "supervisor_entry"),
        ("copy-service", "scalar_join_copy_entry"))]
    # The read-only manifest control stops at its named supervisor store. Keep
    # all entries visible to the projector so an unexpected copy call still fails.
    expected_members = members[:2] if case.name == "manifest-write" else members
    record: dict[str, object] = {"members": expected_members}
    observer = _ScalarJoinObserver(case.symbols, case.windows, case.bitmap, case.bound,
                                   case.name, case.expected_manifest, loaded)
    tail_lines: deque[str] = deque(maxlen=64)
    feed = observer.feed

    def _observe_line(line: str) -> None:
        tail_lines.append(line)
        feed(line)

    observation = boot.boot_image(
        [str(case.simulator), "--config", str(case.profile), "--trace-commit",
         "--terminal-log", str(console), "--inst-limit", str(case.instruction_limit), str(elf)],
        console, boot.entries_of({"members": members}), case.symbols["tohost"],
        case.timeout, log, cwd=case.out, line_observer=_observe_line)
    projection = observation.projection
    events = case.out / f"{case.name}.events"
    events.write_bytes(projection.event_log())
    boot_findings = boot.run_findings(observation, record)
    verdict, code, detail = cd.htif_verdict("".join(tail_lines), observation.returncode)
    observed = observer.finish()
    if source.read_bytes() != assembly or elf.read_bytes() != installed:
        raise ValueError("scalar source or image changed during execution")
    if grants is not None:
        observed["static_grant_sites"] = grants
    result: dict[str, object] = {"name": case.name, "verdict": verdict, "code": code, "detail": detail,
        "ok": not boot_findings and verdict == "pass" and observed["ok"] is True,
        "observations": observed,
        "source_sha256": receipts.digest_bytes(assembly),
        "image_sha256": receipts.digest_bytes(installed), "trace_sha256": receipts.digest(log),
        "boot_observation": {**boot.expected_block(observation, receipts.digest_bytes(installed)),
            "members": expected_members, "records": projection.records,
            "returncode": observation.returncode, "timed_out": observation.timed_out,
            "wall_seconds": observation.wall_seconds, "htif_exit": projection.htif_exit,
            "emulator_verdict": projection.verdict, "findings": boot_findings,
            "production_admission": False, "milestone_acceptance": "open",
            "scope": "bounded scalar checkpoint; reset initialization, no authenticated full-roster boot"}}
    if case.manifest_binding is not None:
        result["manifest_binding"] = case.manifest_binding
    receipts.write(case.out / f"{case.name}.json", result)
    return result


def _focused(root: Path, producer: Path, simulator: Path, receipt: Path) -> dict[str, object]:
    """Recheck the live producer and require the consuming lane's exact model."""
    checked = shared_simulator.read(root, simulator, receipt, producer)
    return {"schema": checked["schema"], "producer": str(producer),
            "full_model_acceptance": checked["full_model_acceptance"],
            "bundled_model_tests": checked["bundled_model_tests"]}


def _compiler(root: Path, ccomp: Path, focused: bool) -> tuple[dict[str, jsonc.Json], dict[str, str]]:
    """Allow the retained Q39 lock only for focused replay of that exact compiler."""
    if not focused or receipts.digest(ccomp) != compiler_provenance.Q39_COMPILER_SHA256:
        return compiler_provenance.read(ccomp)
    provenance, files = compiler_provenance.read(ccomp, compiler_provenance.q39_lock(root))
    if provenance["compiler_sha256"] != compiler_provenance.Q39_COMPILER_SHA256:
        raise ValueError("retained Q39 compiler changed during qualification")
    return provenance, files


def run(root: Path, out: Path, ccomp: Path, arguments: list[str], simulator: Path,
        build_receipt: Path, timeout: int = 1800, *,
        generated_manifest: bool = False, image_manifest: bool = False,
        focused_simulator_root: Path | None = None) -> dict[str, object]:
    generated_manifest = generated_manifest or image_manifest
    out.mkdir(parents=True, exist_ok=True)
    receipts.write(out / "report.json", {"ok": False, "status": "incomplete",
                                       "generated_manifest": generated_manifest})
    try:
        provenance, provenance_files = _compiler(root, ccomp, focused_simulator_root is not None)
    except (OSError, ValueError, TypeError) as error:
        receipts.write(out / "report.json", {"status": "refused", "ok": False,
            "stage": "compiler-provenance", "reason": str(error),
            "generated_manifest": generated_manifest, "production_admission": False,
            "milestone_acceptance": "open", "target_execution": False})
        raise
    inputs, model = receipts.inputs(root, *INPUTS), receipts.inputs(root, "model")
    external = {"compiler": receipts.digest(ccomp), "simulator": receipts.digest(simulator)}
    if external["compiler"] != provenance["compiler_sha256"]:
        raise ValueError("compiler changed after qualification")
    model_receipt = model_build_receipt.capture(build_receipt)
    external["build_receipt"] = model_receipt.sha256
    private = compiler_inputs(arguments)
    focused = None
    if focused_simulator_root is None:
        model_receipt.require_model(external["simulator"], model)
    else:
        focused = _focused(root, focused_simulator_root, simulator, build_receipt)
        if receipts.digest(build_receipt) != model_receipt.sha256:
            raise ValueError("focused simulator receipt changed during preparation")
    args = [str(ccomp), *arguments, "-fverifiedos-typed", f"-I{root / 'components/supervisor/include'}", f"-I{root / 'kernel/include'}"]
    unit = root / "components/supervisor/test/context_join.c"
    snapshot: dict[str, bytes] = {}
    expected_manifest = None
    if generated_manifest:
        unit, snapshot, expected_manifest = lifecycle_target.manifest_unit(root, out)
    unit_bytes = unit.read_bytes() if generated_manifest else b""
    kernel_flags = ["-DVOS_JOIN_IMAGE_MANIFEST"] if image_manifest else []
    kernel = cd.compile_c([*args, *kernel_flags, "-DVOS_JOIN_KERNEL", "-DVOS_JOIN_INITIAL_EPOCH=1",
                           f"-DVOS_JOIN_OWNED_BYTES={copy_partition.OWNED_BYTES}"], unit, out / "kernel", timeout)
    supervisor = cd.compile_c(args, root / "components/supervisor/test/context_join.c", out / "supervisor", timeout)
    if generated_manifest:
        lifecycle_target.manifest_unchanged(root, out, snapshot)
        if unit.read_bytes() != unit_bytes:
            raise ValueError("generated scalar join unit changed during compilation")
    config = copy_service.configuration(root)
    (out / "copy_service_config.h").write_text(copy_service.configuration_header(config), encoding="utf-8")
    copy = cd.compile_c([str(ccomp), *arguments, "-fverifiedos-typed", f"-I{out}",
                        f"-I{root / 'components/copy-service/include'}"], root / "components/copy-service/test/target_unit.c", out / "copy", timeout)
    if kernel.stream is None or supervisor.stream is None or copy.stream is None:
        raise ValueError(f"typed join compilation refused: {kernel.diagnostics};{supervisor.diagnostics};{copy.diagnostics}")
    counts = lifecycle_target.instruction_counts(kernel.stream)
    bound = lifecycle_target.longest_path(counts, copy_partition.OWNED_BYTES, 1 << 26)
    copy_counts = lifecycle_target.instruction_counts(copy.stream)
    # In this immutable entry only initialization loops 64 times, two one-byte
    # stages run, and the empty submit scan executes zero iterations. The most
    # repeated leaf, occupancy, is called ten times. The uniform 128 multiplier
    # exceeds every whole-body traversal count, including 65 initialization
    # traversals and all branch paths. It does not model arbitrary input loads.
    copy_steps = 128 * sum(copy_counts.values()) + 16384
    service_slot = 1 << copy_steps.bit_length()
    hooks = 4 * (copy_partition.OWNED_BYTES // 8 + 33) + 4096
    hooks += 4 * sum(counts.values())  # actual fault helper and dispatch predicates
    client = None
    if image_manifest:
        compiled = cd.compile_c([str(ccomp), *arguments, "-fverifiedos-typed", f"-I{out}",
                                 f"-I{root / 'components/copy-service/include'}"],
                                root / scalar_client.UNIT, out / "client", timeout)
        if compiled.stream is None:
            raise ValueError(f"typed recovery client refused: {compiled.diagnostics}")
        client = compiled.stream
        # At the live visit three publish attempts and one delayed delivery
        # can each check the key. Only the terminal visit copies a byte.
        # Charge eight full traversals, the adapter and stack scrub.
        visit = 8 * sum(lifecycle_target.instruction_counts(client).values()) + 4096
        if visit >= service_slot:
            raise ValueError("client reaction exceeds the timer period")
        bound["client_visit_steps"] = visit
        hooks += visit
    bound["joined_hook_steps"] = hooks
    bound["longest_path_steps"] = cast(int, bound["longest_path_steps"]) + hooks
    boundary = 1 << bound["longest_path_steps"].bit_length()
    backoff_count = (len(json.loads(snapshot["manifest.json"])["payload"]["policy"]["backoff"])
                     if generated_manifest else 1)
    bound.update({"padded_boundary_steps": boundary, "root": str(root), "copy_reaction_steps": copy_steps,
                  "copy_slot_steps": service_slot, "copy_counts": copy_counts,
                  "supervisor_reaction": lifecycle_target.reaction_path(
                      lifecycle_target.instruction_counts(supervisor.stream), backoff_count=backoff_count)})
    instruction_limit = MAX_ROWS * (boundary + max(service_slot, lifecycle_target.SLOT)) + 1048576
    windows = boot_handoff.timer_windows(root)
    imported = {"supervisor_manifest": lifecycle_target.IMAGE_MANIFEST_BASE} if image_manifest else {}
    probe = asm.Assembler(source(root, kernel.stream, supervisor.stream, copy.stream, windows, (0, 1), boundary,
                                 service_slot, generated_manifest=generated_manifest, image_manifest=image_manifest),
                          "layout", text_base=lifecycle_target.TEXT_BASE, data_base=lifecycle_target.DATA_BASE,
                          externals=imported)
    probe.assemble()
    bitmap = kernel_target.revocation_window(root, probe.symbols["grant_slots"])
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(profile, dict):
        raise TypeError("model profile must be an object")
    platform = profile.get("platform")
    if not isinstance(platform, dict):
        raise TypeError("model profile lacks its platform object")
    platform["instructions_per_tick"] = 1
    profile_path = out / "profile.json"
    receipts.write(profile_path, profile)
    cases = []
    controls = ("none", "stale", "incomplete", "manifest-write") if generated_manifest else ("none", "stale", "incomplete")
    if image_manifest:
        controls = (*controls, "interrupted", "scheduled")
    if focused is not None:
        if not image_manifest:
            raise ValueError("the focused recovery probe requires an installed manifest")
        controls = ("none", "interrupted", "scheduled", "manifest-write")
    for defect in controls:
        emitted = source(root, kernel.stream, supervisor.stream, copy.stream, windows, bitmap, boundary,
                         service_slot, defect, generated_manifest=generated_manifest, image_manifest=image_manifest,
                         client=client)
        source_path = out / f"{defect}.s"
        source_path.write_bytes(emitted.encode("utf-8"))
        elf = out / f"{defect}.elf"
        binding = None
        if image_manifest:
            assembler, blob = scalar_wiring.assemble(emitted, expected_manifest)
            elf.write_bytes(blob)
            binding = supervisor_image.verify(
                root, elf.read_bytes(), image_sha256=receipts.digest_bytes(blob),
                address=lifecycle_target.IMAGE_MANIFEST_BASE, size=lifecycle_target.MANIFEST_SLOT,
                checked_snapshot=snapshot, section_name=lifecycle_target.IMAGE_MANIFEST_SECTION)
        else:
            assembler = asm.Assembler(emitted, defect, text_base=lifecycle_target.TEXT_BASE, data_base=lifecycle_target.DATA_BASE)
            image.write_elf(elf, *assembler.assemble())
        if assembler.symbols["scalar_join_copy_code_end"] - assembler.symbols["scalar_join_copy_code"] > copy_partition.CODE_BYTES:
            raise ValueError("copy code exceeds the exact composed PCC extent")
        cases.append(TargetCase(simulator, profile_path, out, defect, assembler.symbols | imported,
                                windows, bitmap, bound, instruction_limit, timeout, expected_manifest,
                                binding, receipts.digest_bytes(emitted.encode("utf-8"))))
    if image_manifest:
        lifecycle_target.manifest_unchanged(root, out, snapshot)
        if unit.read_bytes() != unit_bytes:
            raise ValueError("generated scalar join unit changed during preparation")
    # Assembly and all file creation above are serial. Workers receive immutable
    # source-bound inputs and own only their distinct trace/receipt paths.
    with ProcessPoolExecutor(max_workers=min(os.process_cpu_count() or 1, len(cases))) as pool:
        results = list(pool.map(execute_case, cases))
    unchanged = inputs == receipts.inputs(root, *INPUTS) and model == receipts.inputs(root, "model")
    unchanged &= private == compiler_inputs(arguments) and external == {
        "compiler": receipts.digest(ccomp), "simulator": receipts.digest(simulator),
        "build_receipt": receipts.digest(build_receipt)}
    if not compiler_provenance.unchanged(provenance_files):
        raise ValueError("contained compiler build receipt changed during execution")
    if (focused_simulator_root is not None
            and _focused(root, focused_simulator_root, simulator, build_receipt) != focused):
        raise ValueError("focused simulator binding changed during execution")
    if generated_manifest:
        lifecycle_target.manifest_unchanged(root, out, snapshot)
        if unit.read_bytes() != unit_bytes:
            raise ValueError("generated scalar join unit changed during execution")
    report = {"compiler_provenance": provenance, "compiler_receipts_sha256": provenance_files,
            "ok": unchanged and len(results) == len(controls) and all(item["ok"] is True for item in results),
              "sources": inputs, "model_sources": model, "external": external, "compiler_inputs": private,
              "bound": bound, "results": results, "limits": LIMITS, "instruction_limit": instruction_limit,
              "timeout_seconds_per_image": timeout, "inputs_unchanged": unchanged,
              "generated_manifest": generated_manifest, "image_manifest": image_manifest,
              "focused_simulator": focused, "production_admission": False,
              "milestone_acceptance": "open",
              "production_manifest": {name: hashlib.sha256(data).hexdigest() for name, data in snapshot.items()},
              "expected_manifest_sha256": hashlib.sha256(expected_manifest).hexdigest() if expected_manifest is not None else None}
    receipts.write(out / "report.json", report)
    return report
