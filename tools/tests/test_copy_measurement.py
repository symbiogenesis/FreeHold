# SPDX-License-Identifier: Apache-2.0
"""Replay [measured copy layouts](../../docs/implementation/contracts/roster-measurement.md#timed-copy-visits-and-reclamation)."""

import gzip
import json
from dataclasses import replace
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import (
    compiler_diff,
    copy_measurement,
    copy_sweep,
    image,
    receipts,
    ring,
    ring_measurement,
    ring_trace,
)
from vos.retained_evidence import read_record

_ROOT = TOOLS.parent
_ARCHIVE = _ROOT / "docs/implementation/retained-evidence/m72-m73-copy-visits-20261224"


def _bound(name: str, world: ring.World) -> tuple[dict[str, Any], ring_trace.CopyRingInputs]:
    report = json.loads(read_record(_ARCHIVE / "report.json"))
    ensure(report["milestone_acceptance"] == "open" and not report["full_roster"], "wrong measurement scope")
    row = report["results"][name]
    return row, ring_trace.CopyRingInputs(row["elf_sha256"], row["raw_trace_sha256"],
                                         ring_measurement._scalar_layout(row["layout"]),
                                         world["ring"]["capacity"], world["ring"]["index_span"])


def _project_lower() -> None:
    bound, _ = _bound("lower", ring.declaration(_ROOT)["worlds"][0])
    projected: dict[str, Any] = ring_measurement.project_scalar(
        read_record(_ARCHIVE / "lower.json"), read_record(_ARCHIVE / "lower.charges.json"),
        gzip.decompress((_ARCHIVE / "lower.elf.gz").read_bytes()),
        gzip.decompress((_ARCHIVE / "lower.log.gz").read_bytes()), _ROOT)
    ensure(projected["ring"]["activations"] == bound["activations"],
           "independent scalar projection differs from measured effects")


def _refusals() -> None:
    world = ring.declaration(_ROOT)["worlds"][0]
    row, expected = _bound("lower", world)
    raw = gzip.decompress((_ARCHIVE / "lower.log.gz").read_bytes())
    elf = gzip.decompress((_ARCHIVE / "lower.elf.gz").read_bytes())
    sites = row["sites"]
    visits = copy_measurement.schedule(world, wrap=False)
    _, divisor = copy_measurement.timebase((_ROOT / "model/config/verifiedos.json").read_bytes())

    def refuse(old: bytes, new: bytes, reason: str) -> None:
        mutant = raw.replace(old, new, 1)
        ensure(raw != mutant, f"missing control effect {old!r}")
        binding = replace(expected, raw_trace_sha256=receipts.digest_bytes(mutant))
        _refused(lambda: copy_measurement.measure(elf, mutant, binding, sites, visits, world, divisor=divisor), reason)

    budget = world["ring"]["slot_budget"]
    balance = f"W {sites['balance']:016X} 8 0 "
    refuse(f"{balance}{budget - 1:016X}".encode(), f"{balance}{budget:016X}".encode(), "target debit")
    delivery = f"W {sites['delivered']:016X} 1 0 ".encode()
    refuse(delivery + b"01", delivery + b"02", "Wdelivered")
    send = f"W {expected.layout.send_address:016X} 8 0 ".encode()
    refuse(send + b"0000000000000001", send + b"0000000000000000", "notification store")
    zero = f"W {copy_sweep.GRANT:016X} 8 0 0000000000000000".encode()
    refuse(zero, zero[:-1] + b"1", "zero_grant")
    saved = f"{sites['saved_grants']:016X} 8 ".encode()
    refuse(b"W " + saved + b"0 ", b"W " + saved + b"1 ", "clear the revoked tag")
    refuse(b"R " + saved + b"0 ", b"R " + saved + b"1 ", "stale_0")
    neighbor = f"R {sites['saved_grants'] + 8:016X} 8 1 ".encode()
    start = raw.index(zero)
    end = raw.index(neighbor, start) + len(neighbor)
    refuse(raw[start:end], raw[start:end - 2] + b"0 ", "live neighbor")
    refuse(zero, b"W " + saved + b"1 0000000000000000\n" + zero, "holder region")
    grant = b"C87C00808000FE00"
    # Reuse the exact stored bits before retirement and shift the cursor
    # past the grant without changing the base selected for revocation.
    saved_store = b"W " + saved + b"1 " + grant
    other = f"W {sites['balance'] + 8:016X} 8 1 ".encode()
    refuse(saved_store, other + grant + b"\n" + saved_store, "outside the physical sweep")
    refuse(saved_store, b"S 28 1 " + grant[:-1] + b"8\n" + saved_store, "retired register tag at")
    refuse(zero, b"X 7 1 " + grant[:-1] + b"8\n" + zero, "reappeared before release")
    # Preserve the group result and revocation decision. These changes differ
    # only from loaded memory or the store that established the last value.
    stack = sites["__vos_stack"]
    for address in (stack, sites["saved_grants"] + 16):
        unused = f"R {address:016X} 8 0 0000000000000000".encode()
        refuse(unused, unused[:-1] + b"1", "holder store history")
    writes = [line for line in raw.splitlines() if line.startswith(b"W ") and b" 8 1 " in line
              and stack <= int(line.split()[1], 16) < stack + compiler_diff.STACK_BYTES]
    latest = writes[-1]
    start = raw.rindex(latest)
    prefix = raw[raw.rindex(b"\nI ", 0, start):start]
    refuse(prefix + latest, prefix + latest.replace(b" 8 1 ", b" 8 0 "), "holder store history")
    different = latest[:-1] + f"{int(latest[-1:], 16) ^ 1:X}".encode()
    refuse(prefix + latest, prefix + different, "holder store history")


def _response_controls() -> None:
    """A new raw trace identity cannot excuse an inconsistent machine observation."""
    world = ring.declaration(_ROOT)["worlds"][0]
    row, expected = _bound("lower", world)
    layout = expected.layout
    raw = gzip.decompress((_ARCHIVE / "lower.log.gz").read_bytes())
    elf = gzip.decompress((_ARCHIVE / "lower.elf.gz").read_bytes())
    visits = copy_measurement.schedule(world, wrap=False)
    _, divisor = copy_measurement.timebase((_ROOT / "model/config/verifiedos.json").read_bytes())

    def changed(blob: bytes, reason: str) -> None:
        ensure(blob != raw, f"missing response control for {reason}")
        binding = replace(expected, raw_trace_sha256=receipts.digest_bytes(blob))
        _refused(lambda: copy_measurement.measure(elf, blob, binding, row["sites"], visits, world,
                                                  divisor=divisor), reason)

    def flip(pc: int, kind: bytes, reason: str) -> None:
        # Keep the width, tag, PC and instruction intact. Change only the low result bit.
        start = raw.index(f" {pc:016X} ".encode())
        position = raw.index(b"\n" + kind + b" ", start)
        end = raw.index(b"\n", position + 1)
        ensure(b"\nI " not in raw[start:end], "effect belongs to a later instruction")
        digit = int(raw[end - 1:end], 16) ^ 1
        changed(raw[:end - 1] + f"{digit:X}".encode() + raw[end:], reason)

    flip(layout.take.stop + 20, b"W", "expected arm")
    flip(layout.take.stop + 32, b"R", "expected recheck_tail")
    flip(layout.submit.start + 24, b"W", "submission differs")
    flip(layout.submit.start + 52, b"R", "expected submit_head")
    exchange = layout.submit.start + 112
    for kind, field in ((b"R", "old_arm"), (b"W", "disarm"), (b"X", "observed_arm")):
        flip(exchange, kind, f"expected {field}")
    for addr, width, name in ((layout.request_output, 4, "client_request"), (layout.length_output, 8, "client_length")):
        line = f"R {addr:016X} {width} 0 {1:0{2 * width}X}".encode()
        changed(raw.replace(line, line[:-1] + b"0", 1), f"expected {name}")
    for pc in (layout.drain_checkpoint, row["sites"]["reuse_clock"]):
        flip(pc, b"R", "CLINT sample")


def _packed_bases() -> None:
    from vos.holdfast_packet_caller import _data_capability

    # Exercise normalization, region correction and a one-past cursor
    # against the existing exact bounds packer.
    for exponent in range(30):
        for mantissa in (0, 1, 31, 32, 127, 192, 255):
            base = mantissa << exponent
            for length in (1, 8, 63, 64, 127):
                if exponent and length < 64:
                    continue
                size = length << exponent
                if base + size >= 1 << 36:
                    continue
                bits = _data_capability(base, size, 9)
                for offset in (0, size // 2, size - 1, size):
                    ensure(copy_sweep._base(bits + offset) == base, "incorrect packed capability base")
    grant = copy_sweep.GRANT
    ensure(all(copy_sweep._retired(_data_capability(grant + offset, 1, 1)) for offset in range(8))
           and not copy_sweep._retired(_data_capability(grant - 8, 16, 1) + 8)
           and not copy_sweep._retired(_data_capability(0, 1 << 36, 25) + grant),
           "revocation followed the cursor or missed a sub-granule base")


def _partial_holder_store() -> None:
    """A subword store preserves the other bytes but removes the containing tag."""
    base = 0x1000
    block = bytes(range(copy_sweep.BLOCK))
    loads = image.FixedElfLoads(0, (image.LoadSegment(base, image.PF_R | image.PF_W, block),))
    _refused(lambda: copy_sweep._HolderImage(loads, base + 1, len(block)), "aligned sweep blocks")
    _refused(lambda: copy_sweep._HolderImage(loads, base, 2 * len(block)), "writable physical load")
    holder = copy_sweep._HolderImage(loads, base, len(block))
    _refused(lambda: holder.store(base + 2, 4, 0, 0), "invalid pre-retirement")
    _refused(lambda: holder.store(base, 4, 1, 0), "invalid pre-retirement")
    holder.store(base, 8, 1, 0xFFEEDDCCBBAA9988)
    holder.store(base + 4, 4, 0, 0x12345678)
    mixed = 0x12345678BBAA9988
    _refused(lambda: holder.check(base, 1, mixed, False), "holder store history")
    holder.check(base, 0, mixed, False)
    _refused(lambda: holder.check(base, 0, mixed, False), "reordered holder")
    _refused(holder.report, "incomplete sweep")
    for offset in range(8, len(block), 8):
        holder.check(base + offset, 0, int.from_bytes(block[offset:offset + 8], "little"), False)
    record = holder.report()
    ensure(record["stores"] == 2 and record["written_granules"] == 1 and record["tags_before_sweep"] == 0,
           "partial stores changed untouched bytes, retained the tag or double-counted the granule")


def cases() -> list[Case]:
    return [Case("independent scalar projection matches measured lower activation charges", _project_lower),
            Case("rehashed debit, delivery, send, release and stale grant errors are refused", _refusals),
            Case("rehashed arm, recheck, generation, atomic, client and clock changes fail", _response_controls),
            Case("retirement selects the packed base granule across cursor and exponent changes", _packed_bases),
            Case("sweep reconstruction retains partial stores and checks every loaded byte", _partial_holder_store)]
