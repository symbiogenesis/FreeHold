# SPDX-License-Identifier: Apache-2.0
"""Exercise scalar load and capture handoffs with a physical-memory test double."""

import gzip
import json
import tempfile
from collections.abc import Callable
from dataclasses import replace
from functools import cache, partial
from pathlib import Path

from tests.harness import Case, ensure
from vos import (
    asm,
    boot,
    dialect,
    image,
    jsonc,
    receipts,
    retained_evidence,
    rtl_boot,
    rtl_boot_port,
    rtltrace,
)

ROOT = Path(__file__).resolve().parents[2]


@cache
def _fixture() -> tuple[boot.Recipe, bytes, bytes, str]:
    recipe = boot.load_recipe(ROOT, "tools/boot/fixture-recipe.json")
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory)
        record = boot.compose(ROOT, recipe, out)
        ensure(not boot.stale(ROOT, record, out), "stale fixture")
        raw = (out / "image.elf").read_bytes()
    configuration = (ROOT / recipe.configuration).read_bytes()
    return recipe, raw, configuration, receipts.digest_bytes(configuration)


def _refused(run: Callable[[], object], phrase: str) -> None:
    try:
        run()
    except ValueError as error:
        ensure(phrase in str(error), f"unexpected refusal: {error}")
        return
    raise AssertionError(f"missing refusal: {phrase}")


class Memory:
    """Independent sparse backing bytes with a reset epoch and a gated write aperture."""

    def __init__(self, fault: str = "") -> None:
        self.fault = fault
        self.epoch = 0
        self.running = False
        self.open = False
        self.sealed = False
        self.releases: list[int] = []
        self.ranges: list[tuple[int, int, int]] = []
        self.ram: dict[int, int] = {}

    def reset(self) -> None:
        self.epoch += 1
        self.running = False
        self.open = False
        self.sealed = False
        self.ranges.clear()
        self.ram.clear()

    def begin(self) -> int:
        if self.running:
            raise rtl_boot.LoaderError("target running")
        self.reset()
        self.open = True
        return self.epoch

    def write(self, attempt: int, segment: image.LoadSegment) -> int:
        if attempt != self.epoch or not self.open or self.running:
            raise rtl_boot.LoaderError("write gate closed")
        address, flags, data = segment.address, segment.flags, segment.data
        if self.ranges:
            if self.fault == "reset-during-load":
                self.reset()
                raise rtl_boot.LoaderError("interrupted write")
            if self.fault == "short":
                return len(data) - 1
            if self.fault == "address":
                address += 8
            if self.fault == "permissions":
                flags ^= image.PF_W
        self.ranges.append((address, flags, len(data)))
        self.ram.update(enumerate(data, address))
        return len(data)

    def seal(self, attempt: int, entry: int) -> rtl_boot.Readback:
        ensure(attempt == self.epoch and self.open, "seal without an active load")
        self.open = False
        self.sealed = True
        if self.fault == "corruption":
            self.ram[entry] ^= 1
        if self.fault == "dropped":
            self.ranges.pop()
        segments = tuple(image.LoadSegment(address, flags, bytes(self.ram[address + i] for i in range(size)))
                         for address, flags, size in sorted(self.ranges))
        observed = rtl_boot.Readback(
            attempt + int(self.fault == "epoch"),
            "0" * 64 if self.fault == "configuration" else _fixture()[3],
            self.fault != "reset", self.fault == "writable",
            entry + 4 if self.fault == "entry" else entry,
            segments, (entry,) if self.fault == "tag" else ())
        if self.fault == "reset-after-readback":
            self.reset()
        return observed

    def release(self, attempt: int) -> bool:
        if attempt != self.epoch or self.open or self.running or not self.sealed:
            return False
        self.releases.append(attempt)
        self.running = True
        return True

    def abort(self, attempt: int) -> None:
        if attempt == self.epoch:
            self.reset()


def _clean_reload(target: Memory) -> rtl_boot.Loaded:
    ensure(not target.releases and not target.running and not target.open, "refusal must hold reset")
    stale = target.epoch - 1
    ensure(not target.release(stale) and not target.release(target.epoch),
           "an old or unsealed request released reset")
    target.fault = ""
    loaded = rtl_boot.load(target, *_fixture())
    ensure(target.releases == [loaded.attempt] and not target.open, "one release after complete load")
    ensure(loaded.loads.entry == loaded.entries[0][0], "wrong reset entry")
    ensure(len(target.ram) == sum(len(s.data) for s in loaded.loads.segments), "wrong physical extent")
    return loaded


def _clean() -> None:
    target = Memory()
    run = _clean_reload(target)
    before = target.ram.copy()
    _refused(lambda: target.write(run.attempt, run.loads.segments[0]), "write gate closed")
    _refused(lambda: rtl_boot.load(target, *_fixture()), "target running")
    ensure(target.running and target.ram == before and len(target.releases) == 1,
           "execution allowed a loader operation")


def _fault(fault: str, phrase: str) -> None:
    port = Memory(fault)
    _refused(lambda: rtl_boot.load(port, *_fixture()), phrase)
    _clean_reload(port)


def _inputs() -> None:
    recipe, raw, config, digest = _fixture()
    port = Memory()
    _refused(lambda: rtl_boot.load(port, recipe, raw[:-1], config, digest), "wrong image")
    _refused(lambda: rtl_boot.load(port, recipe, raw + b" ", config, digest), "wrong image")
    _refused(lambda: rtl_boot.load(port, recipe, raw, config + b" ", digest), "wrong configuration")
    _refused(lambda: rtl_boot.load(port, replace(recipe, expected=None), raw, config, digest),
             "missing reference")
    reordered = replace(recipe, members=tuple(reversed(recipe.members)))
    _refused(lambda: rtl_boot.load(port, reordered, raw, config, digest), "first distinct")
    data_entry = replace(recipe.members[1], text_base=recipe.tohost)
    wrong = replace(recipe, members=(recipe.members[0], data_entry))
    _refused(lambda: rtl_boot.load(port, wrong, raw, config, digest), "aligned executable")
    shifted = replace(recipe.members[1], text_base=recipe.members[1].text_base + 4)
    wrong = replace(recipe, members=(recipe.members[0], shifted, *recipe.members[2:]))
    _refused(lambda: rtl_boot.load(port, wrong, raw, config, digest), "executable load bases")
    first = replace(recipe.members[0], data_base=recipe.members[0].data_base + 8)
    wrong = replace(recipe, members=(first, *recipe.members[1:]))
    _refused(lambda: rtl_boot.load(port, wrong, raw, config, digest), "writable load")
    wrong = replace(recipe, composer=boot.ComposerAttachment("fixture", 0x80010000))
    _refused(lambda: rtl_boot.load(port, wrong, raw, config, digest), "read-only load")
    ensure(not port.epoch, "wrong inputs reached the target")
    _clean_reload(port)


def _placement(fault: str) -> None:
    recipe, raw, config, _ = _fixture()
    target = Memory()
    parsed = json.loads(jsonc.strip_comments(config.decode()))
    regions = parsed["memory"]["regions"]
    main = next(r for r in regions if r["attributes"]["mem_type"] == "MainMemory")
    if fault == "overlap":
        regions.append(main)
    else:
        main["attributes"][fault] = False
    changed = json.dumps(parsed).encode()
    _refused(lambda: rtl_boot.load(target, recipe, raw, changed, receipts.digest_bytes(changed)),
             "one main-memory" if fault == "overlap" else "region permissions")
    ensure(not target.epoch, "unsuitable memory map reached staging")
    _clean_reload(target)


def _capture() -> None:
    run = _clean_reload(Memory())
    # Carry only entry, ecall and HTIF store sites. Effects are synthetic.
    code = {s.address: s.data for s in run.loads.segments if s.flags & image.PF_X}
    lines: list[str] = []
    console = b"FKS\n"
    values = iter([*(0x0101 << 48 | char for char in console), 1])
    store = dialect.encode("sd", [dialect.REGISTERS["t0"], 0, dialect.REGISTERS["c31"]], 0)
    trap = dialect.encode("ecall", [], 0)
    order = 0
    for entry, _ in run.entries:
        body = code[entry]
        for offset in range(0, len(body), 4):
            word = int.from_bytes(body[offset:offset + 4], "little")
            if offset and word not in (store, trap):
                continue
            lines.append(f"I {order} {entry + offset:016X} {word:08X}")
            order += 1
            if word == trap:
                lines.append("T 0 11")
            if word == store:
                lines.append(f"W {run.tohost:X} 8 0 {next(values):016X}")
    frame = rtltrace.carry_v2(lines)
    inspect = partial(rtl_boot.compare, run, attempt=run.attempt, frame=frame,
                      console=console, complete=True)
    result = inspect()
    ensure(result.event_sha256 == run.expected.event_sha256 and result.console == console,
           "fixture boot projection")
    _refused(lambda: inspect(complete=False), "incomplete")
    _refused(lambda: inspect(attempt=run.attempt - 1), "stale")
    _refused(lambda: inspect(frame=frame[:-1]), "ends inside a line")
    _refused(lambda: inspect(frame=rtltrace.carry_v2([*lines, lines[0]])), "after the HTIF exit")
    _refused(lambda: inspect(frame=rtltrace.carry_v2(lines[1:])), "another hart or reset PC")
    _refused(lambda: inspect(console=console[:-1]), "console differs")
    _refused(lambda: inspect(frame=rtltrace.carry_v2(lines[:-1])), "successful HTIF")
    _refused(lambda: inspect(frame=rtltrace.carry_v2([line for line in lines if line != "T 0 11"])),
             "events differ")
    _refused(lambda: inspect(frame=frame.replace(b"T 0 11", b"T 1 11")), "interrupt comparison")
    _refused(lambda: inspect(frame=rtltrace.carry_v2([lines[0][:-8] + "FFFFFFFF", *lines[1:]])),
             "differs from fixed image")


def _physical_readback() -> None:
    recipe, elf, config, digest = _fixture()
    loads = rtl_boot.load(Memory(), recipe, elf, config, digest).loads
    ram = bytearray(65536)
    for segment in loads.segments:
        first = segment.address - asm.TEXT_BASE
        ram[first:first + len(segment.data)] = segment.data
    snapshot = [f"3 {digest} 1 0 {loads.entry:x} {asm.TEXT_BASE:x}",
                *(f"0 {ram[start:start + 32][::-1].hex()}" for start in range(0, len(ram), 32))]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "readback.txt"

        def verify(lines: list[str]) -> None:
            path.write_text("\n".join(lines), encoding="ascii")
            observed = rtl_boot_port.readback(path, list(loads.segments))
            rtl_boot._verify(observed, 3, digest, loads)

        verify(snapshot)
        for changed, phrase in (
                (snapshot[:-1], "invalid physical snapshot"),
                (snapshot + snapshot[-1:], "invalid physical snapshot"),
                (["4" + snapshot[0][1:], *snapshot[1:]], "stale attempt"),
                ([snapshot[0], "0 " + "00" * 32, *snapshot[2:]], "physical readback"),
                ([*snapshot[:-1], "8 " + "00" * 32], "capability tags"),
                ([*snapshot[:-1], "0 " + "ff" * 32], "outside the loads")):
            _refused(partial(verify, changed), phrase)


def _live_readback() -> None:
    bundle = ROOT / "docs/implementation/retained-evidence/r3-scalar-loader-20261231"
    report = json.loads(gzip.decompress(retained_evidence.read_record(bundle / "report.json.gz")))
    boot_run = report["boot_fixture"]
    arm = report["runs"]["boot-fixture"]
    loaded = replace(rtl_boot.load(Memory(), *_fixture()), attempt=boot_run["released"])
    ensure(boot_run["held"] == [1, 2, 3, 4] and loaded.attempt == 5, "boot epochs")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "snapshot"
        for epoch, name in enumerate(("omit_word", "change_word", "tag_word", "reset_after", "boot-fixture"), 1):
            snapshot = gzip.decompress(retained_evidence.read_record(bundle / f"{name}.txt.gz"))
            ensure(receipts.digest_bytes(snapshot) == boot_run["snapshots"][name], "readback identity")
            path.write_bytes(snapshot)
            observed = rtl_boot_port.readback(path, loaded.loads.segments)
            verify = partial(rtl_boot._verify, observed, epoch, loaded.configuration_sha256, loaded.loads)
            if name in ("omit_word", "change_word", "tag_word"):
                _refused(verify, boot_run["refusals"][name])
            else:
                verify()
    frame = ("\n".join(arm["frame"]) + "\n").encode("ascii")
    inspect = partial(rtl_boot.compare, loaded, attempt=loaded.attempt, frame=frame,
                      console=bytes.fromhex(boot_run["console_hex"]), complete=True)
    result = inspect()
    ensure(result.trace_digest == loaded.expected.trace_digest and result.events == boot_run["events"],
           "live fixture trace and events")
    # ECALL has a zero trap value. The captured instruction must survive decode.
    _refused(lambda: inspect(frame=frame.replace(b" 00000073 1 6", b" 00000000 1 6")), "differs from fixed image")


def cases() -> list[Case]:
    faults = {
        "short": "incomplete transfer", "reset-during-load": "interrupted write",
        "address": "physical readback", "permissions": "physical readback",
        "corruption": "physical readback", "dropped": "load count",
        "epoch": "stale attempt", "configuration": "target configuration",
        "reset": "unsafe reset", "writable": "unsafe reset",
        "entry": "reset entry", "tag": "capability tags",
        "reset-after-readback": "expired before release",
    }
    return [
        Case("fixture-load-and-lockout", _clean),
        Case("physical-sram-readback", _physical_readback),
        Case("live-boot-physical-and-trap-replay", _live_readback),
        Case("reviewed-inputs-and-entries", _inputs),
        *(Case(f"loader-refuses-{fault}", partial(_fault, fault, phrase))
          for fault, phrase in faults.items()),
        *(Case(f"placement-{fault}", partial(_placement, fault))
          for fault in ("overlap", "readable", "writable", "executable")),
        Case("synchronous-boot-capture", _capture),
    ]
