# SPDX-License-Identifier: Apache-2.0
"""Replay [measured copy layouts](../../docs/implementation/contracts/roster-measurement.md#timed-copy-visits-and-reclamation)."""

import gzip
import json
from dataclasses import replace
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import (
    copy_measurement,
    copy_sweep,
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

    def refuse(old: bytes, new: bytes, reason: str) -> None:
        mutant = raw.replace(old, new, 1)
        ensure(raw != mutant, f"missing control effect {old!r}")
        binding = replace(expected, raw_trace_sha256=receipts.digest_bytes(mutant))
        _refused(lambda: copy_measurement.measure(elf, mutant, binding, sites, visits, world), reason)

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


def cases() -> list[Case]:
    return [Case("independent scalar projection matches measured lower activation charges", _project_lower),
            Case("rehashed debit, delivery, send, release and stale grant errors are refused", _refusals)]
