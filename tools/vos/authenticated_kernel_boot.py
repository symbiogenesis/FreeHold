# SPDX-License-Identifier: Apache-2.0
"""Sign a scalar reset ELF and compare every installed load at M-mode entry.

The [scalar handoff](../../docs/implementation/contracts/boot-roster.md#2a-scalar-integration-and-producer-joins)
still needs its production root distribution, RoT and signed generation.
Here the caller supplies reset-state code and a checked policy. The simulator
loads the wrapper, development root and reference ELF as one trusted input.
"""

import hashlib
import json
import os
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path

from vos import (
    asm,
    assembly_sources,
    boot,
    boot_chain,
    boot_chain_target,
    boot_crypto,
    boot_crypto_target,
    boot_handoff,
    compiler_diff,
    image,
    lifecycle_target,
    package_artifacts,
    receipts,
    shared_simulator,
    supervisor,
    supervisor_image,
    supervisor_manifest,
    trace,
)

ENTRY = 0x82000000
STACK = ENTRY + 0x10000
BUFFER = ENTRY + 0x20000
PUBLIC = ENTRY + 0x21000
SIGNATURE = ENTRY + 0x22000
PREFIX = ENTRY + 0x24000
SNAPSHOT = ENTRY + 0x800000
LIMIT = ENTRY + 0x1000000
MAGIC = b"VOSKERN2"


@dataclass(frozen=True)
class Installation:
    image: bytes
    entry: int
    report: dict[str, object]


@dataclass(frozen=True)
class _Payload:
    sections: tuple[image.FixedSection, ...]
    offsets: tuple[int, ...]
    symbols: dict[str, tuple[str, int]]
    entry: int
    manifest: image.FixedSection

    @property
    def tohost(self) -> int:
        return self.symbols["tohost"][1]


def _decode(payload: bytes) -> _Payload:
    """Accept exactly the source writer's layout so no symbol or load can be lost."""
    if len(payload) > LIMIT - SNAPSHOT:
        raise ValueError("scalar reset ELF exceeds the signed snapshot window")
    loads = image.read_fixed_loads(payload, allow_empty_loads=True)
    executable = image.ExecutableImage(tuple((s.address, s.data) for s in loads.segments
                                             if s.flags == image.PF_R | image.PF_X))
    if executable.word(loads.entry) is None:
        raise ValueError("scalar entry has no executable word")
    headers, names, exports = package_artifacts._elf_symbols(payload)
    sections: dict[int, image.FixedSection] = {}
    offsets = []
    for index, (start, kind, flags, address, offset, size, *_) in enumerate(headers):
        if kind != image.SHT_PROGBITS:
            continue
        name = names[start:names.index(0, start)].decode()
        if (address < 0x80000000 or address + size > 0x100000000
                or (address < LIMIT and address + size > ENTRY)):
            raise ValueError(f"{name}: outside scalar memory or overlapping the boot window")
        sections[index] = image.FixedSection(name, address, payload[offset:offset + size],
            writable=bool(flags & image.SHF_WRITE), executable=bool(flags & image.SHF_EXECINSTR))
        offsets.append(offset)
    symbols: dict[str, tuple[str, int]] = {}
    for raw, _, index, value in exports[1:]:
        if index not in sections or raw.decode() in symbols:
            raise ValueError("undefined or duplicate scalar reset symbol")
        symbols[raw.decode()] = (sections[index].name, value)
    ordered = tuple(sections.values())
    if image.elf_bytes(ordered, symbols, loads.entry) != payload:
        raise ValueError("noncanonical scalar reset ELF or load/section disagreement")
    if "tohost" not in symbols or symbols["tohost"][1] % 8:
        raise ValueError("signed scalar payload requires an aligned tohost symbol")
    package_artifacts.verify_observation_symbol(payload, symbols["tohost"])
    manifests = [s for s in ordered if s.name in (supervisor_manifest.SECTION, ".manifest")]
    if len(manifests) != 1 or len(manifests[0].data) != supervisor_manifest.SLOT:
        raise ValueError("expected one complete physical supervisor manifest")
    return _Payload(ordered, tuple(offsets), symbols, loads.entry, manifests[0])


def _message(payload: bytes, layout: _Payload) -> bytes:
    return (struct.pack("<8sQQQ", MAGIC, layout.entry, layout.tohost, len(payload))
            + hashlib.shake_256(payload).digest(32))


def _sign(root: Path, work: Path, message: bytes) -> tuple[boot_crypto.Case, dict[str, object]]:
    """Check the disposable signature independently with the native firmware and OpenSSL."""
    constants = boot_handoff.header_constants(root, "firmware/include/vos_signature.h")
    sources = receipts.inputs(root, *boot_crypto.SOURCE_FILES)
    binary = boot_crypto.build(root, work)
    identity = receipts.digest(binary)
    with tempfile.TemporaryDirectory(dir=work) as private:
        signer = boot_chain_target.MlDsaSigner(Path(private),
            public_bytes=constants["VOS_MLDSA87_PUBLIC_BYTES"],
            signature_bytes=constants["VOS_MLDSA87_SIGNATURE_BYTES"])
        case = boot_crypto.Case("scalar", boot_chain.MLDSA, signer.public, message, b"",
                                signer.sign(message), True)
        variants = (case,
            replace(case, name="wrong-entry", message=boot_chain.flip(message, 8), expected=False),
            replace(case, name="wrong-digest", message=boot_chain.flip(message, 32), expected=False),
            replace(case, name="wrong-signature", signature=boot_chain.flip(case.signature, 100),
                    expected=False))
        for variant in variants:
            if (boot_crypto.invoke(binary, work, variant) is not variant.expected
                    or boot_crypto.openssl_verify(work, variant) is not variant.expected):
                raise ValueError(f"unexpected scalar signature verdict for {variant.name}")
        signing = signer.identity()
    if sources != receipts.inputs(root, *boot_crypto.SOURCE_FILES) or receipts.digest(binary) != identity:
        raise ValueError("native scalar verifier changed during signing")
    return case, {"signer": signing, "native_verifier_sha256": identity, "sources": sources,
                  "native_and_openssl": {v.name: v.expected for v in variants},
                  "message": message.hex(), "signature": case.signature.hex()}


def _argument(register: int, address: int, size: int, *, writable: bool = False) -> list[str]:
    """Pass the byte count separately from its power-of-two authority."""
    extent = 1 << (size - 1).bit_length()
    if size < 1 or address % extent:
        raise ValueError("unaligned boot verifier input")
    return [f"li x5, {address}", f"csetaddr c{register}, c4, x5",
            f"li x5, {extent}", f"csetbounds c{register}, c{register}, x5",
            f"li x5, {7 if writable else 3}", f"candperm c{register}, c{register}, x5",
            f"li x{register + 1}, {size}"]


def _verify_signature(case: boot_crypto.Case, size: int) -> list[str]:
    """Verify the complete signed header and hash its reference ELF on the target."""
    stack = boot_crypto_target.STACK_BYTES
    lines: list[str] = [f"li x5, {STACK}", "csetaddr c2, c4, x5", f"li x5, {stack}",
             "csetbounds c2, c2, x5", "cincoffset c2, c2, x5",
             "li x5, 0xffe", "candperm c2, c2, x5",
             *_argument(10, PUBLIC, len(case.pk)), *_argument(12, PREFIX, len(case.message)),
             "cmove c14, cnull", "li x15, 0", *_argument(16, SIGNATURE, len(case.signature)),
             "call main", "bnez x10, bad_signature",
             *_argument(10, BUFFER, 32, writable=True), *_argument(12, SNAPSHOT, size),
             "call vos_shake256", f"li x5, {PREFIX}", "csetaddr c6, c4, x5",
             f"li x5, {BUFFER}", "csetaddr c7, c4, x5"]
    for i in range(0, 32, 8):
        field = int.from_bytes(case.message[i:i + 8], "little")
        lines.extend([f"ld x5, {i}(c6)", f"li x8, {field}", "bne x5, x8, bad_header",
                      f"ld x5, {32 + i}(c6)", f"ld x8, {i}(c7)", "bne x5, x8, bad_header"])
    return lines


def _compare(layout: _Payload) -> list[str]:
    lines: list[str] = []
    for i, (section, offset) in enumerate(zip(layout.sections, layout.offsets, strict=True)):
        if not section.data:
            continue
        lines += [f"li x5, {section.addr}", "csetaddr c6, c4, x5",
                  f"li x5, {SNAPSHOT + offset}", "csetaddr c7, c4, x5"]
        words, tail = divmod(len(section.data), 8) if section.addr % 8 == 0 else (0, len(section.data))
        for count, stride, op in ((words, 8, "ld"), (tail, 1, "lbu")):
            if count:
                label = f"compare_{i}_{stride}"
                lines += [f"li x8, {count}", f"{label}:", f"{op} x9, 0(c6)", f"{op} x10, 0(c7)",
                          "bne x9, x10, bad_load", f"cincoffsetimm c6, c6, {stride}",
                          f"cincoffsetimm c7, c7, {stride}", "addi x8, x8, -1",
                          f"bnez x8, {label}"]
    return lines


class ComparisonObserver:
    """Check each installed read against its signed partner until the reset ELF starts."""

    def __init__(self, payload: bytes, *, corrupt: int | None = None) -> None:
        self._layout = _decode(payload)
        self._active = False
        self._entered = False
        self._reference = False
        self._extent = 0
        self._cursor = 0
        self._total = 0
        self._pairs = 0
        self._corrupt = corrupt
        self._refused = False

    def feed(self, line: str) -> None:
        if self._entered or not line.startswith(("I ", "R ", "W ", "T ")):
            return
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            raise ValueError("malformed scalar comparison record")
        kind, _, fields, _ = parsed
        if kind == "I":
            if fields[0] == ENTRY:
                if self._active:
                    raise ValueError("repeated scalar comparison entry")
                self._active = True
            elif fields[0] == self._layout.entry:
                if not self._active or self._corrupt is not None:
                    raise ValueError("unexpected scalar transfer")
                self._entered = True
            return
        if not self._active:
            return
        if kind == "W" and self._refused and fields == (self._layout.tohost, 8, 0, 187):
            return
        sections = self._layout.sections
        while self._extent < len(sections) and self._cursor == len(sections[self._extent].data):
            self._extent += 1
            self._cursor = 0
        if kind != "R" or self._extent == len(sections) or self._refused:
            raise ValueError("unexpected effect during scalar comparison")
        section = sections[self._extent]
        width = 8 if section.addr % 8 == 0 and self._cursor + 8 <= len(section.data) else 1
        at = section.addr + self._cursor
        value = int.from_bytes(section.data[self._cursor:self._cursor + width], "little")
        last = self._cursor + width == len(section.data) and section.addr == self._corrupt
        if self._reference:
            at = SNAPSHOT + self._layout.offsets[self._extent] + self._cursor
            self._pairs += 1
            self._total += width
            self._cursor += width
            self._refused = last
        elif last:
            value ^= 0x80 << (8 * (width - 1))
        if fields != (at, width, 0, value):
            raise ValueError(f"unexpected scalar comparison read at {at:#x}")
        self._reference = not self._reference

    def finish(self) -> dict[str, int]:
        if self._corrupt is None:
            if not self._entered or self._total != sum(len(s.data) for s in self._layout.sections):
                raise ValueError("scalar transfer lacks complete installed-byte comparison")
        elif not self._refused:
            raise ValueError("scalar control missed the differing installed byte")
        return {"compared_bytes": self._total, "read_pairs": self._pairs}


def _wrap(payload: bytes, layout: _Payload, case: boot_crypto.Case,
          verifier: str | None) -> bytes:
    if _message(payload, layout) != case.message:
        raise ValueError("signed scalar message differs from the payload")
    lines = [".text", "_start:", "cmove c4, c1"]
    extra = []
    if verifier is not None:
        lines += _verify_signature(case, len(payload))
        extra = [image.FixedSection(".boot_stack", STACK, bytes(boot_crypto_target.STACK_BYTES),
                                   writable=True),
                 image.FixedSection(".boot_digest", BUFFER, bytes(32), writable=True),
                 image.FixedSection(".boot_pk", PUBLIC, case.pk),
                 image.FixedSection(".boot_signature", SIGNATURE, case.signature),
                 image.FixedSection(".boot_header", PREFIX, case.message)]
    lines += [*_compare(layout), "cmove c1, c4", "auipcc c7, 0", f"li x5, {layout.entry}",
              "csetaddr c7, c7, x5", "csealentry c7, c7"]
    lines += [f"cmove c{i}, cnull" for i in range(2, 32) if i != 7]
    lines += ["cjalr cnull, c7, 0", "bad_signature:", "li x8, 181", "j refuse",
              "bad_header:", "li x8, 183", "j refuse", "bad_load:", "li x8, 187",
              "refuse:", f"li x5, {layout.tohost}", "csetaddr c6, c4, x5", "sd x8, 0(c6)",
              "halt:", "j halt"]
    if verifier is not None:
        lines.append(compiler_diff.normalize(verifier))
    (code, data), _, entry = asm.Assembler("\n".join(lines), "signed-scalar", text_base=ENTRY).assemble()
    if data.data or len(code.data) > STACK - ENTRY:
        raise ValueError("boot verifier exceeds fixed executable reservation")
    blob = image.elf_bytes([*layout.sections, image.FixedSection(".boot", entry, bytes(code.data),
                            executable=True), image.FixedSection(".boot_snapshot", SNAPSHOT, payload),
                            *extra], layout.symbols, entry)
    image.read_fixed_loads(blob, allow_empty_loads=True)
    package_artifacts.verify_observation_symbol(blob, layout.symbols["tohost"])
    if image.read_only_section(blob, ".boot_snapshot").data != payload:
        raise ValueError("signed reference ELF changed during installation")
    return blob


def install(root: Path, work: Path, payload: bytes, *, openssl_root: Path | None = None,
            target_signature: bool = False,
            manifest_address: int = lifecycle_target.IMAGE_MANIFEST_BASE) -> Installation:
    """Wrap one reset ELF. The default traced path verifies the signature on the host."""
    layout = _decode(payload)
    manifest = supervisor_image.verify(root, payload, image_sha256=receipts.digest_bytes(payload),
        address=manifest_address, size=supervisor_manifest.SLOT, section_name=layout.manifest.name)
    key = "VOS_OPENSSL_ROOT"
    original = os.environ.get(key)
    try:
        if openssl_root is not None:
            os.environ[key] = str(openssl_root)
        case, signed = _sign(root, work.resolve(), _message(payload, layout))
    finally:
        if original is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = original
    verifier = None
    if target_signature:
        _, streams = boot_crypto_target.staged(root)
        verifier = streams[boot_chain.MLDSA]
    blob = _wrap(payload, layout, case, verifier)
    bound = supervisor_image.verify(root, blob, image_sha256=receipts.digest_bytes(blob),
        address=manifest_address, size=supervisor_manifest.SLOT, section_name=layout.manifest.name)
    if manifest["production_manifest"] != bound["production_manifest"]:
        raise ValueError("scalar projection changed during installation")
    return Installation(blob, ENTRY, {
        "schema_version": 2, "scope": "development-key scalar reset handoff",
        "payload_sha256": receipts.digest_bytes(payload), "image_sha256": receipts.digest_bytes(blob),
        "payload_entry": layout.entry, "boot_entry": ENTRY, "tohost": layout.tohost,
        "manifest": bound, "authentication": signed,
        "comparison_bytes": sum(len(s.data) for s in layout.sections),
        "target_verifier_sha256": receipts.digest_bytes(verifier.encode()) if verifier is not None else None,
        "target_signature_installed": target_signature,
        "trusted_snapshot": not target_signature, "production_admission": False, "full_roster": False,
        "rot_release": False, "reset_authority": True,
    })


MMODE_BASE = 0x8000_0000
KERNEL_BASE = 0x8001_0000
SUP_BASE = 0x8002_0000
MANIFEST_BASE = 0x8003_0000
DATA_BASE = 0x8004_0000
TOHOST_BASE = 0x8004_4000
PART1_BASE = 0x8005_0000
PART2_BASE = 0x8005_1000
ROOT_TABLE_BYTES = 48  # 6 x 8-byte capabilities
MANIFEST_BYTES = supervisor_manifest.SLOT
INIT_DESC_BYTES = 64

def _mmode_source(kernel_len: int) -> str:
    return f"""
.text
_start:
    # c1 = reset store root, pcc = reset execute root.
    cmove c4, c1
    # Load tohost capability early for failure reporting.
    li x31, {TOHOST_BASE}
    csetaddr c19, c4, x31
    li x31, 8
    csetboundsimm c19, c19, 8
    # Build complete 48-byte root-set table (6 x 8-byte capabilities) in DATA_BASE.
    li x31, {DATA_BASE}
    csetaddr c10, c4, x31
    li x31, {ROOT_TABLE_BYTES}
    csetboundsimm c10, c10, {ROOT_TABLE_BYTES}

    # Entry 0: kernel data root (RW, 4 KiB)
    li x31, {DATA_BASE + 0x100}
    csetaddr c5, c4, x31
    li x31, 4096
    csetbounds c5, c5, x31
    li x31, 6
    candperm c5, c5, x31
    sc c5, 0(c10)

    # Entry 1: supervisor read-only manifest root.
    li x31, {MANIFEST_BASE}
    csetaddr c5, c4, x31
    li x31, {MANIFEST_BYTES}
    csetbounds c5, c5, x31
    li x31, 2
    candperm c5, c5, x31
    sc c5, 8(c10)

    # Entry 2: tohost reporting capability (RW, 8 bytes)
    sc c19, 16(c10)

    # Entry 3: partition 1 text cap
    li x31, {PART1_BASE}
    csetaddr c5, c4, x31
    li x31, 64
    csetboundsimm c5, c5, 64
    sc c5, 24(c10)

    # Entry 4: partition 2 text cap
    li x31, {PART2_BASE}
    csetaddr c5, c4, x31
    li x31, 64
    csetboundsimm c5, c5, 64
    sc c5, 32(c10)

    # Entry 5: supervisor code capability (RX, no ASR!)
    auipcc c5, 0
    li x31, {SUP_BASE}
    csetaddr c5, c5, x31
    li x31, 256
    csetbounds c5, c5, x31
    li x31, 0x1cb
    candperm c5, c5, x31
    sc c5, 40(c10)

    # Restrict root table itself to read-only capability load (perm 0xcb).
    li x31, 0xcb
    candperm c10, c10, x31

    # Fixture init descriptor at DATA_BASE + 0x80 (64 bytes, R only).
    li x31, {DATA_BASE + 0x80}
    csetaddr c12, c4, x31
    li x31, 1
    sd x31, 0(c12)
    li x31, {ROOT_TABLE_BYTES}
    sd x31, 8(c12)
    li x31, {MANIFEST_BYTES}
    sd x31, 16(c12)
    li x31, {INIT_DESC_BYTES}
    csetboundsimm c12, c12, {INIT_DESC_BYTES}
    li x31, 0xcb
    candperm c12, c12, x31

    # Build kernel sentry (no-link jump target).
    auipcc c7, 0
    li x31, {KERNEL_BASE}
    csetaddr c7, c7, x31
    li x31, {kernel_len}
    csetbounds c7, c7, x31
    csealentry c7, c7

    # Zero ALL non-ABI registers before handoff (preserve c7=target, c10=roots, c12=init_desc).
    cmove c1, cnull
    cmove c2, cnull
    cmove c3, cnull
    cmove c4, cnull
    cmove c5, cnull
    cmove c6, cnull
    cmove c8, cnull
    cmove c9, cnull
    cmove c11, cnull
    cmove c13, cnull
    cmove c14, cnull
    cmove c15, cnull
    cmove c16, cnull
    cmove c17, cnull
    cmove c18, cnull
    cmove c19, cnull
    cmove c20, cnull
    cmove c21, cnull
    cmove c22, cnull
    cmove c23, cnull
    cmove c24, cnull
    cmove c25, cnull
    cmove c26, cnull
    cmove c27, cnull
    cmove c28, cnull
    cmove c29, cnull
    cmove c30, cnull
    cmove c31, cnull

    # No-link sentry jump into kernel.
    cjalr cnull, c7, 0

"""

def _kernel_source(*, bad_root: bool) -> str:
    return f"""
.text
_start:
    # Set kernel trap handler (mtcc) first.
    auipcc c5, 0
    li x6, trap
    csetaddr c5, c5, x6
    cspecialrw cnull, mtcc, c5

    # Validate ALL 6 root-table entries (48 bytes total).
    cgetlen x6, c10
    li x7, {ROOT_TABLE_BYTES}
    bne x6, x7, kfail
    cgettag x6, c10
    beqz x6, kfail

    # Load kernel data (0), manifest_ro (8), tohost (16), p1 (24), p2 (32), sup_code (40).
    lc c18, 0(c10)
    cgettag x6, c18
    beqz x6, kfail
    lc c11, 8(c10)
    cgettag x6, c11
    beqz x6, kfail
    lc c19, 16(c10)
    cgettag x6, c19
    beqz x6, kfail
    lc c20, 24(c10)
    cgettag x6, c20
    beqz x6, kfail
    lc c21, 32(c10)
    cgettag x6, c21
    beqz x6, kfail
    lc c22, 40(c10)
    cgettag x6, c22
    beqz x6, kfail

    # Check the synthetic descriptor magic and extent.
    cgetlen x6, c12
    li x7, {INIT_DESC_BYTES}
    bne x6, x7, kfail
    ld x6, 0(c12)
    li x7, 1
    bne x6, x7, kfail

    # Clear the manifest handle in the bad-root control.
    {"cmove c11, cnull" if bad_root else "nop"}
    cgettag x6, c11
    beqz x6, kfail

    # Save tohost in mtdc for trap exit reporting.
    cspecialrw cnull, mtdc, c19

    # Dispatch non-ASR supervisor via mret (c22 -> mepcc, c11 -> manifest_ro, c19 -> tohost).
    cspecialrw cnull, mepcc, c22
    cmove c10, c11
    cmove c11, c19
    # Clear kernel-private root handles before mret.
    cmove c12, cnull
    cmove c18, cnull
    cmove c19, cnull
    cmove c20, cnull
    cmove c21, cnull
    cmove c22, cnull
    mret

trap:
    cspecialrw c19, mtdc, cnull
    li x5, 97
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c19)
trap_halt:
    j trap_halt

kfail:
    li x5, 95
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c19)
kfail_halt:
    j kfail_halt
"""


def _supervisor_source(expected_first_word: int, *, write_manifest: bool) -> str:
    store_line = "sw x5, 0(c10)" if write_manifest else "nop"
    return f"""
.text
_start:
    # Read first word of immutable read-only .manifest load (c10) and verify.
    lw x5, 0(c10)
    li x6, {expected_first_word}
    bne x5, x6, sup_fail
    # Optional manifest-write refusal control: must trap before mutating any byte!
    {store_line}
    li x5, 1
    sd x5, 0(c11)
sup_halt:
    j sup_halt
sup_fail:
    li x5, 99
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c11)
sup_fail_halt:
    j sup_fail_halt
"""


def _fixture_payload(root: Path, mode: str) -> bytes:
    """A tag and manifest-access fixture. The separate joined caller supplies real C."""
    snapshot = supervisor.checked_manifest(root)
    manifest = supervisor_manifest.slot_bytes(json.loads(snapshot["manifest.json"])["payload"])
    first_word = struct.unpack_from("<I", manifest)[0]

    def text(name: str, address: int, source: str) -> image.FixedSection:
        (code, _), _, _ = asm.Assembler(source, name, text_base=address).assemble()
        return image.FixedSection(f".text.{name}", address, bytes(code.data), executable=True)

    kernel = text("kernel", KERNEL_BASE, _kernel_source(bad_root=mode == "bad-root"))
    return image.elf_bytes([
        text("mmode", MMODE_BASE, _mmode_source(len(kernel.data))),
        kernel,
        text("sup", SUP_BASE, _supervisor_source(first_word, write_manifest=mode == "manifest-write")),
        image.FixedSection(".manifest", MANIFEST_BASE, manifest),
        image.FixedSection(".data", DATA_BASE, bytes(0x5000), writable=True),
        image.FixedSection(".part1", PART1_BASE, b"\x13\x00\x00\x00" * 16, executable=True),
        image.FixedSection(".part2", PART2_BASE, b"\x13\x00\x00\x00" * 16, executable=True),
    ], {"tohost": (".data", TOHOST_BASE)}, MMODE_BASE)


def _flip_load(blob: bytes, base: int) -> bytes:
    """Corrupt the final byte of exactly one installed PT_LOAD, after signing."""
    headers, _, _ = package_artifacts._elf_symbols(blob)
    [(offset, size)] = [(s[4], s[5]) for s in headers if s[1] == image.SHT_PROGBITS and s[3] == base]
    changed = bytearray(blob)
    changed[offset + size - 1] ^= 0x80
    return bytes(changed)


def _execute(root: Path, work: Path, simulator: Path, case: Installation, mode: str,
             corrupt: int | None, expected: int, *, traced: bool) -> dict[str, object]:
    blob = case.image if corrupt is None else _flip_load(case.image, corrupt)
    path = work / f"{mode}.elf"
    path.write_bytes(blob)
    log = work / f"{mode}.log"
    limit = 500_000 if traced else 2_000_000_000
    command = [str(simulator), "--config", str(root / boot_handoff.MAIN_CONFIG),
               *(["--trace-commit"] if traced else []), "--inst-limit", str(limit), str(path)]
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.run(command, cwd=work, stdout=stream, stderr=subprocess.STDOUT,
                                 timeout=60 if traced else 1800, check=False)
    if path.read_bytes() != blob:
        raise ValueError(f"{mode}: scalar boot image changed during execution")
    output = log.read_text(encoding="utf-8")
    ending = boot_chain_target.classify(output, process.returncode, limit)
    if ending.code != expected or ending.kind != ("failure" if expected else "success"):
        raise ValueError(f"scalar boot {mode}: expected HTIF {expected}, observed {ending}")
    result: dict[str, object] = {"mode": mode, "htif_exit": ending.code, "process_exit": process.returncode,
        "image_sha256": receipts.digest_bytes(blob), "log_sha256": receipts.digest(log)}
    if traced:
        loads = image.read_fixed_loads(blob)
        words = image.ExecutableImage(tuple((s.address, s.data) for s in loads.segments
                                            if s.flags == image.PF_R | image.PF_X))
        entries = {ENTRY: "compare", MMODE_BASE: "setup", KERNEL_BASE: "kernel", SUP_BASE: "supervisor"}
        signed_elf = image.read_only_section(case.image, ".boot_snapshot")
        observer = ComparisonObserver(bytes(signed_elf.data), corrupt=corrupt)
        projection = boot.project(boot._observe(output.splitlines(), observer.feed), entries,
                                  TOHOST_BASE, image_word=words.word, strict_trace=True)
        result.update(observer.finish())
        wanted = ["ENTER compare"]
        if corrupt is None:
            wanted += ["ENTER setup", "ENTER kernel"]
            if mode != "bad-root":
                wanted.append("ENTER supervisor")
            if mode == "manifest-write":
                wanted.append("TRAP")
        transitions = [event for event in projection.events if not event.startswith("HTIF ")]
        if (projection.instruction_findings or projection.trace_finding is not None
                or projection.htif_exit != expected or boot.verdict_code(projection.verdict) != expected
                or transitions != [*wanted, f"EXIT {expected}"] or projection.console
                or len(projection.events) != len(wanted) + 2):
            raise ValueError(f"{mode}: unexpected scalar boot trace {projection.events}, "
                             f"{projection.instruction_findings}, {projection.trace_finding}")
        result.update({"events": projection.events, "retired": projection.retired,
                       "trace_digest": projection.trace_digest})
    return result


def run_campaign(root: Path, work: Path, simulator: Path, receipt: Path,
                 build_source: Path | None = None, *, openssl_root: Path | None = None,
                 target_signature: bool = False) -> dict[str, object]:
    """Reuse each signed image across all its controls."""
    work.mkdir(parents=True, exist_ok=True)
    report = work / "report.json"
    receipts.write(report, {"ok": False, "status": "incomplete"})
    checked = shared_simulator.read(root, simulator, receipt, build_source)
    inputs = ("tools/vos/authenticated_kernel_boot.py", "tools/vos/boot_chain_target.py",
              "tools/vos/boot.py", "tools/vos/boot_crypto.py", "tools/vos/boot_crypto_target.py", *assembly_sources.INPUTS,
              "tools/vos/supervisor_image.py", "tools/vos/supervisor_manifest.py",
              "tools/composer/generated/manifest.json", "firmware/crypto/target", *boot_crypto.SOURCE_FILES)
    sources = receipts.inputs(root, *inputs)
    installs: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    controls: dict[str, tuple[tuple[str, int | None, int], ...]]
    if target_signature:
        controls = {"pass": (("invalid-signature", SIGNATURE, 90), ("pass", None, 0),
                             ("invalid-snapshot", SNAPSHOT, 91))}
    else:
        controls = {"pass": (("pass", None, 0), ("tamper", KERNEL_BASE, 93),
                             ("tamper-supervisor", SUP_BASE, 93), ("tamper-manifest", MANIFEST_BASE, 93),
                             ("tamper-data", DATA_BASE, 93)),
                    "bad-root": (("bad-root", None, 95),),
                    "manifest-write": (("manifest-write", None, 97),)}
    for name, cases in controls.items():
        case = install(root, work / name, _fixture_payload(root, name), openssl_root=openssl_root,
                       target_signature=target_signature, manifest_address=MANIFEST_BASE)
        installs[name] = case.report
        # Independent image/log paths share the same signature and immutable reference bytes.
        with ThreadPoolExecutor(max_workers=min(2, os.process_cpu_count() or 1)) as pool:
            runs = [pool.submit(_execute, root, work, simulator, case, mode, corrupt, expected,
                                traced=not target_signature) for mode, corrupt, expected in cases]
            for run in runs:
                result = run.result()
                results.append(result)
                print(f"ok signed boot {result['mode']} (HTIF {result['htif_exit']})", flush=True)
    if (sources != receipts.inputs(root, *inputs)
            or checked != shared_simulator.read(root, simulator, receipt, build_source)):
        raise ValueError("scalar boot inputs changed during execution")
    answer = {"ok": True, "scope": "synthetic root-table and manifest-access probes",
              "target_signature": target_signature, "traced": not target_signature,
              "production_admission": False, "full_roster": False, "rot_release": False,
              "sources": sources, "simulator_sha256": receipts.digest(simulator),
              "build_receipt_sha256": receipts.digest(receipt), "installations": installs,
              "cases": results}
    receipts.write(report, answer)
    return answer
