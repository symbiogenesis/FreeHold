# SPDX-License-Identifier: Apache-2.0
"""Offline Q35d source, installed-byte and refusal checks on actual Rocq output."""

import tempfile
from collections.abc import Callable
from pathlib import Path

from tests.harness import Case, ensure
from vos import holdfast_pin, holdfast_q35, q35d
from vos.corpus import find_root

ROOT = find_root()
EVIDENCE = ROOT / holdfast_pin.EVIDENCE_REL
RETURNS = "q35d-stage0-returns-d52b107-20261212/manifest.json"
RETURNS_SHA = "67cfd37b808beae2d3294ba95b692761da9b2d9d4395cbefa905c8e0360d41ef"


def _probe() -> holdfast_q35._Bundle:
    return holdfast_q35._Bundle(EVIDENCE, f"{q35d.ENTRY}/manifest.json", q35d.ENTRY_SHA)


def _refuse(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except ValueError as error:
        ensure(reason in str(error), f"unexpected refusal: {error}")
        return
    raise AssertionError(f"expected refusal: {reason}")


def retained_reduction() -> None:
    probe = _probe()
    run = holdfast_q35._Bundle(EVIDENCE, RETURNS, RETURNS_SHA)
    report = run.document("report.json")
    ensure(q35d.render(ROOT, probe).encode() == run.member("Stage0.v.txt"), "staged source differs")
    ensure(q35d.observations(run.member("stdout.txt"), probe) == report["cases"],
           "return observations differ")
    seconds, peak = run.member("usage.txt").split()
    ensure(0 < float(seconds) == report["elapsed_seconds"] <= q35d.LIMIT_SECONDS
           and 0 < int(peak) == report["peak_rss_kib"] <= q35d.LIMIT_BYTES // 1024,
           "invalid measured resource bound")
    ensure(not run.member("stderr.txt") and report["exit"] == 0
           and report["entry_manifest_sha256"] == q35d.ENTRY_SHA
           and report["canonical_manifest_sha256"] == q35d.CANONICAL_SHA
           and report["function_contracts_proved"] is report["production_qualification"] is False,
           "replay boundary differs")


def input_controls() -> None:
    probe = _probe()
    binding = probe.document("byte-binding.json")
    _refuse(lambda: q35d._kernel(ROOT, {**binding, "hex": binding["hex"][:-2]}),
            "installed instructions differ")
    _refuse(lambda: q35d._kernel(ROOT, {**binding, "image_sha256": "0" * 64}), "kernel ELF differs")
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        first = probe.document("report.json")["private_term_files"][0]
        (directory / Path(first["path"]).name).write_bytes(b"substituted")
        _refuse(lambda: q35d._inputs(ROOT, directory, directory / "work", probe), "private input differs")


def result_controls() -> None:
    probe = _probe()
    run = holdfast_q35._Bundle(EVIDENCE, RETURNS, RETURNS_SHA)
    stdout = run.member("stdout.txt")
    overlap, touching, _ = run.document("report.json")["cases"]
    result = f"Returned {overlap['return_pc']} 0 {overlap['retired']}".encode()
    right = touching["right"]
    boundary = f"{right['offset']}, {right['width']}, true, Returned".encode()
    for before, after, reason in (
        (b"true, false", b"false, false", "entry capability"),
        (b"false, Returned", b"true, Returned", "slot oracle"),
        (result, result.replace(b" 0 ", b" 1 "), "slot oracle"),
        (result, b"Returned 0 0 1", "return PC"),
        (result, result.rsplit(b" ", 1)[0] + b" 999", "instruction budget"),
        (boundary, b"0, 1, true, Returned", "slot geometry"),
        (b"Returned", b"Budget", "did not return"),
        (b"MissingRegister pma_regions", b"MissingRegister PC", "refusal"),
        (b"ReadRefused", b"WriteRefused", "refusal"),
        (b"BadReturn", b"Returned", "refusal"),
    ):
        changed = stdout.replace(before, after, 1)
        ensure(changed != stdout, "inactive mutation")
        _refuse(lambda data=changed: q35d.observations(data, probe), reason)


def cases() -> list[Case]:
    return [
        Case("retained canonical case results match live harness and assembled bytes", retained_reduction),
        Case("changed byte interval, ELF and private term refuse", input_controls),
        Case("changed geometry, oracle, retirement, return and refusal controls", result_controls),
    ]
