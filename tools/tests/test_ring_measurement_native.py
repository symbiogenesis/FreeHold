# SPDX-License-Identifier: Apache-2.0
"""Bind native [isolated copy bursts](../../docs/implementation/contracts/roster-measurement.md#checking-isolated-bursts) to the progress analyzer."""

import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from itertools import product
from pathlib import Path
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.host_c import SANITIZER_FLAGS, check_replacement_mutants, compile_support_objects
from tests.test_ring_measurement import _blob, _fixture, _run
from vos import copy_service, receipts, ring_bursts, ring_measurement, toolenv
from vos import ring as ring_owner

ROOT = TOOLS.parent
COPY = ROOT / "components/copy-service"
HARNESS = COPY / "test/bursts.c"


def _observe(records: Iterator[str], batch: int, count: int, side: int,
             withheld: bool, start: int, charges: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    ensure(next(records) == f"burst {batch} {count} {side} {int(withheld)}", "missing isolated burst")
    events: list[dict[str, Any]] = []
    requests: list[dict[str, Any]] = []
    for row in records:
        kind, *fields = row.split()
        if kind == "end":
            ensure(fields == [str(count)], "queue high water differs from the isolated arrival count")
            break
        if kind == "result":
            identifier, operation, length, signal = map(int, fields)
            ensure(identifier == len(requests) + 1 and operation == len(requests) % 2
                   and length == 2 and signal in (0, 1),
                   "unexpected native result")
            ensure(events[-1].get("request_id") == str(identifier) and events[-1]["kind"] == "complete",
                   "result differs from the released request")
            requests.append({**charges[operation], "payload_bytes": length, "notifications": signal})
            continue
        event: dict[str, Any] = {"kind": kind, "tick": int(fields[0])}
        if kind in ("publish", "service", "complete"):
            ensure(len(fields) == 2, "missing request identity")
            event["request_id"] = fields[1]
        else:
            ensure(kind in ("arm", "recheck", "hint", "credit") and len(fields) == 1, "bad marker")
        events.append(event)
    else:
        raise AssertionError("truncated native burst")
    ensure(len(requests) == count, "missing request result")
    ids = [str(i + 1) for i in range(count)]
    for kind in ("publish", "service", "complete"):
        observed = [e["request_id"] for e in events if e["kind"] == kind]
        ensure(observed == ids, f"{kind} violated FIFO identity")
    for event in events:
        offset = {"service": 2, "complete": 2, "hint": 2, "credit": 1}.get(event["kind"], 0)
        ensure(event["tick"] == start + offset, "unexpected service visit or release")
    kinds = [e["kind"] for e in events]
    last = max(i for i, kind in enumerate(kinds) if kind == "publish")
    ensure((last > kinds.index("arm")) + (last > kinds.index("recheck")) == side,
           "last arrival missed the selected cut")
    activation = {"tick": events[-1]["tick"], "queue_high_water": count,
                  "notifications": kinds.count("hint"), "activation_overhead_cost": 1, "requests": requests}
    return activation, {"withhold_credits": withheld, "events": events}


def _analyze(output: bytes, image: str, composition: str, maximum: int) -> None:
    records = iter(output.decode("ascii").splitlines())
    # Use the test roster identity and clock scale. Charge each operation at
    # its declared bounds for this fixture, with one unit of activation overhead.
    capture, _ = _fixture(ROOT)
    world = ring_owner.declaration(ROOT)["worlds"][0]
    charges: list[dict[str, Any]] = []
    for operation in world["operations"][:2]:
        limits = dict(zip(world["operation_record_fields"], operation["record"], strict=True))
        charges.append({"operation": operation["name"], "segment_count": 1,
                        **{key: limits[key] for key in ring_measurement.COST_FIELDS}})
    ring = capture["rings"][0]
    key = ring["ring_id"]
    for batch in range(1, maximum + 1):
        activations, bursts = [], []
        sizes = sorted({1, max(1, batch - 1)})
        for count, side, withheld in product(sizes, range(3), (False, True)):
            activation, burst = _observe(records, batch, count, side, withheld, len(bursts) * 3, charges)
            activations.append(activation)
            bursts.append(burst)
        ring["activations"] = activations
        binding = receipts.digest_bytes(_blob({"fixture": composition, "batch": batch}))
        capture["identity"].update(image_sha256=image, composition_sha256=binding)
        capture["window"]["end_tick"] = activations[-1]["tick"] + 1
        result = _run(capture, capture["identity"], ROOT)
        summary = result.rings[0]
        ensure(not result.findings and result.milestone_acceptance == "open", "wrong activation verdict")
        ensure(summary.observed_notifications == len(bursts), "pending hints were lost")
        ensure(summary.generated_notifications == len(bursts) + (4 if len(sizes) > 1 else 0),
               "lost coalesced sends")
        evidence = _blob({"capture_sha256": result.capture_sha256, "complete": True, "rings": {key: bursts}})
        policy = {"batch_size": batch, "bound_ticks": 2, "allow_failure": False}
        plan = {"capture_sha256": result.capture_sha256,
                "bursts_sha256": receipts.digest_bytes(evidence), "rings": {key: policy}}
        report = ring_bursts.analyze(result, _blob(plan), evidence)
        ensure(report["rings"] == {key: {"bound_ticks": 2, "longest_ticks": 2, "batch_size": batch,
                                          "requests": 6 * sum(sizes)}}, "wrong isolated progress report")
        policy["bound_ticks"] = 1
        try:
            ring_bursts.analyze(result, _blob(plan), evidence)
        except ValueError as error:
            ensure("exceeded progress bound" in str(error), str(error))
        else:
            raise AssertionError("accepted a deadline shorter than the observed native visit gap")
    ensure(next(records, None) is None, "unexpected trailing native activity")


def _mutations(lane: Path, args: list[str], objects: list[str]) -> None:
    source = HARNESS.read_text(encoding="utf-8")
    service = (COPY / "src/copy_service.c").read_text(encoding="utf-8")
    check_replacement_mutants(lane, args, objects, source.replace('#include "copy_service.c"', service), (
        ("borrow_credit", "if (!n || n > credits)", "if (!n)"),
        ("wait_for_credit", "i < batch && queued()", "credits && i < batch && queued()"),
        ("wait_for_full", "i < batch && queued()", "count == batch && i < batch && queued()"),
        ("lost_final", "i < batch && queued()", "i + 1 < count && i < batch && queued()"),
        ("stale_payload", "destination[i] = source[i];", "destination[i] = source[i] | 0x80U;"),
        ("wrong_id", "*request = slot->life.request;", "*request = slot->life.request + 1;"),
        ("lost_signal", "*signal = vos_copy_word_exchange(&ring->armed, 0);", "*signal = 0;"),
        ("extra_visit", "visit(DRAIN);", "assert(vos_exec_advance(&frame, &cursor)); visit(DRAIN);"),
        ("lost_recheck", "const uint32_t consumed = vos_copy_index_load(&ring->consumed);",
         "const uint32_t consumed = 0;"),
    ))


def native_bursts() -> None:
    config = copy_service.configuration(ROOT)
    header = copy_service.configuration_header(config).encode("ascii")
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="copy-bursts-", dir=work) as scratch:
        lane = Path(scratch)
        (lane / "copy_service_config.h").write_bytes(header)
        composition = receipts.digest_bytes(header + HARNESS.read_bytes())
        reference = None
        for name, flags in (("clang", copy_service.CFLAGS), ("gcc", SANITIZER_FLAGS)):
            compiler = shutil.which(name)
            if compiler is None:
                raise RuntimeError(f"native burst measurements require {name}")
            args = [compiler, *flags, "-DVOS_HOST_MODEL", "-DVOS_EFFECTS_TYPED", f"-I{lane}",
                    f"-I{COPY / 'include'}", f"-I{COPY / 'src'}", f"-I{ROOT / 'kernel/include'}",
                    f"-I{ROOT / 'components/supervisor/include'}"]
            objects = compile_support_objects(lane, args, (
                ROOT / "kernel/src/context.c", ROOT / "kernel/src/executive.c",
                ROOT / "kernel/src/effects.c", ROOT / "components/supervisor/src/supervisor.c"))
            binary = lane / f"bursts-{name}"
            built = subprocess.run([*args, str(HARNESS), *objects, "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60, check=False)
            ensure(built.returncode == 0, built.stderr)
            image = receipts.digest(binary)
            ran = subprocess.run([str(binary)], capture_output=True, timeout=60, check=False)
            ensure(ran.returncode == 0, ran.stderr.decode(errors="replace"))
            ensure(image == receipts.digest(binary), "native executable drift")
            if reference is not None:
                ensure(ran.stdout == reference, "native compilers disagree on the burst observations")
            reference = ran.stdout
            _analyze(reference, image, composition, config.batch)
            if name == "gcc":
                _mutations(lane, args, objects)


def cases() -> list[Case]:
    return [Case("native partial copy batches drain in one scheduled visit", native_bursts, lane="guest")]
