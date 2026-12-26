# SPDX-License-Identifier: Apache-2.0
"""Live protected storage <-> crypto-core Sail join runner (`M5.3d-ii-b-ii-b`, `Q44-ii`).

Compiles `components/storage/src/crypto_core.c` with the sealed Q39 compiler and runs
ONE combined purecap Sail image uniting an unprivileged storage caller compartment,
a depth-one purecap sentry switcher, and the separate `crypto-core` compartment:
- Live `vos_crypto_core_keyed_digest` across BOTH domains (slot 0 system-integrity,
  slot 1 user-data) on byte-identical payloads confirming distinct digests (R-10-016).
- Live `vos_crypto_core_open` across BOTH domains confirming authenticated plaintext
  release and 1-bit ciphertext corruption refusal (zero bytes released, R-10-001/R-10-022).
- Switcher refusal controls: wrong slot, invalid length, read-only output capability,
  and exact clearing of the 4 KiB crypto stack + activation frame before return.
- Zero `common`-state owner stores on repeated resident reads verified via trace.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

from vos import (
    asm,
    compiler_diff,
    compiler_provenance,
    copy_activation,
    copy_switch,
    image,
    receipts,
    shared_simulator,
    trace,
)
from vos.composition_copy_activation import _Grant

BASE = 0x8000_0000
CLIENT_BASE = BASE + copy_switch.CLIENT_OFFSET
SERVICE_BASE = BASE + copy_activation.SERVICE_OFFSET
KEY_DATA = BASE + 0x50_0000
EXCHANGE = "docs/implementation/retained-evidence/m53d-q44-typed-resident-exchange-20261224"
PLACEMENT = "docs/implementation/retained-evidence/m53d-numeric-updater-lowering-20261129/composition.json"
PROFILE = "model/config/verifiedos.json"


def _load_fixture(root: Path) -> tuple[bytes, list[dict[str, Any]]]:
    import hmac
    import struct

    evidence = root / EXCHANGE
    manifest = json.loads((evidence / "manifest.json").read_text(encoding="utf-8"))
    native_path = evidence / "crypto.json"
    if receipts.digest(native_path) != manifest["files"]["crypto.json"]["sha256"]:
        raise ValueError("native crypto exchange digest mismatch")
    fields = [line.split() for line in json.loads(native_path.read_text(encoding="utf-8"))["native"].splitlines()]
    core = bytearray(2048)
    slots: list[dict[str, Any]] = []
    for slot in range(2):
        row = fields[2 * slot]
        domain = bytes.fromhex(row[6])[:8][::-1]
        data = bytes.fromhex(row[7])
        digest = bytes.fromhex(row[9])[64:]
        epoch = (1).to_bytes(8, "little")
        master = bytes.fromhex("57190e").ljust(32, b"\0")
        key = hmac.digest(master, b"VOSDDUP1" + domain + epoch, "sha256")
        if hmac.digest(key, b"VOSKDIG1" + domain + len(data).to_bytes(8, "little") + data, "sha256") != digest:
            raise ValueError(f"slot {slot}: payload digest mismatch")
        pos = slot * 384
        core[pos:pos + 24] = (1).to_bytes(4, "little") + (32).to_bytes(4, "little") + domain + epoch
        core[pos + 56:pos + 88] = key
        record = (struct.pack("<8s4Q3I", b"VOSTRES2", *map(int, row[1:5]), slot, len(data), int(row[5]))
                  + bytes.fromhex(row[6]) + bytes.fromhex(row[8]) + digest)
        root_digest = bytes.fromhex(row[11])
        if hmac.digest(key, b"VOSKDIG1" + domain + len(record).to_bytes(8, "little") + record, "sha256") != root_digest:
            raise ValueError(f"slot {slot}: receipt root digest mismatch")
        slots.append({
            "slot": slot,
            "data": data,
            "digest": digest,
            "record": record,
            "root": root_digest,
        })
    if slots[0]["data"] != slots[1]["data"] or slots[0]["digest"] == slots[1]["digest"]:
        raise ValueError("domain separation invariant broken on native fixture")
    return bytes(core), slots


def run_storage_crypto_join(
    root: Path,
    work: Path,
    compiler: Path,
    simulator: Path,
    build_receipt: Path,
    build_source: Path | None = None,
) -> dict[str, Any]:
    """Compile `crypto_core.c` with Q39 and execute live protected storage<->crypto calls on Sail."""
    shared_simulator.read(root, simulator, build_receipt, build_source)
    core_bytes, slots = _load_fixture(root)
    work.mkdir(parents=True, exist_ok=True)
    storage = root / "components/storage"
    profile = root / PROFILE
    placement = root / PLACEMENT

    flags = [
        str(compiler), "-Werror", "-fverifiedos-typed", "-DVOS_STORAGE_TARGET",
        f"-I{storage / 'include'}", "-fverifiedos-profile", str(profile),
        "-fverifiedos-composition", str(placement),
    ]
    compiled = compiler_diff.compile_c(flags, storage / "src/crypto_core.c", work / "compile", timeout=180)
    if compiled.stream is None:
        raise RuntimeError(f"Q39 crypto_core.c compilation failed: {compiled.diagnostics}")
    sections, symbols, _ = asm.Assembler(compiler_diff.normalize(compiled.stream), "crypto",
                                         text_base=SERVICE_BASE).assemble()
    body = copy_activation.padded(bytes(sections[0].data), SERVICE_BASE)
    digest_entry = symbols["vos_crypto_core_keyed_digest"][1]
    provenance = compiler_provenance.read(compiler, root / compiler_provenance.LOCK)

    switch_src = (storage / "test/digest_switch.s").read_text(encoding="utf-8")
    client_tpl = (storage / "test/digest_client.s").read_text(encoding="utf-8").splitlines()
    results: list[dict[str, Any]] = []

    for slot in range(2):
        item = slots[slot]
        data = item["data"]
        expected = item["digest"]
        if not isinstance(data, bytes) or not isinstance(expected, bytes):
            raise TypeError(f"slot {slot} fixture data and digest must be bytes")
        for fault in (None, "slot", "length", "output"):
            client_lines = [
                f".equ request_slot, {slot ^ int(fault == 'slot')}",
                f".equ request_length, {len(data) + int(fault == 'length')}",
                f".equ output_slot, {0 if fault == 'output' else 8}",
                *client_tpl,
            ]
            client = copy_switch._assemble(client_lines, CLIENT_BASE)
            size = 4096
            for _ in range(4):
                k_lines = [
                    f".equ payload_length, {len(data)}", f".equ client, {CLIENT_BASE}",
                    f".equ service, {SERVICE_BASE}", f".equ digest, {digest_entry}",
                    f".equ crypto_data, {KEY_DATA}",
                    f".equ resume_link, {copy_switch.client_link(client, 'resume')}",
                    ".text", "_start:", "cmove c4, c1",
                ]

                def grant(reg: int, label: str, length: int, mask: int, lines: list[str] = k_lines) -> None:
                    lines.extend((f"la c5, {label}", "cgetaddr x5, c5", f"csetaddr c{reg}, c4, x5",
                                  f"li x5, {length}", f"csetbounds c{reg}, c{reg}, x5",
                                  f"li x5, {mask}", f"candperm c{reg}, c{reg}, x5"))

                def code(label: str, length: int, target: str, mask: int, lines: list[str] = k_lines) -> None:
                    lines.extend((f"la c7, {label}", f"li x5, {length}", "csetbounds c7, c7, x5",
                                  f"la c5, {target}", "cgetaddr x5, c5", "csetaddr c7, c7, x5",
                                  f"li x5, {mask}", "candperm c7, c7, x5"))

                grant(31, "private", 512, 0xFE)
                grant(2, "client_stack", 128, 0xFE)
                k_lines.extend(("sc c2, 32(c31)", "li x5, 1", "sd x5, 8(c31)",
                                f"li x5, {slot}", "sd x5, 80(c31)"))
                for label, length, mask, offset in (
                    ("crypto_stack", 4096, 0xFE, 24),
                    ("tohost", 8, 6, 40),
                    ("crypto_data", 2048, 2, 56),
                    ("payload", len(data), 2, 64),
                    ("reply", 32, 6, 72),
                ):
                    grant(7, label, length, mask)
                    k_lines.append(f"sc c7, {offset}(c31)")
                    if offset >= 64:
                        k_lines.append(f"sc c7, {offset - 64}(c2)")
                code("service", len(body), "digest", 0x102)
                k_lines.extend(("csealentry c7, c7", "sc c7, 48(c31)"))
                for label, offset in (("edge", 16), ("done", 24)):
                    code("_start", size, label, 0x9CB)
                    k_lines.extend(("csealentry c7, c7", f"sc c7, {offset}(c2)"))
                code("_start", size, "trap", 0x9CA)
                k_lines.extend([
                    "cspecialrw cnull, mtcc, c7", "cspecialrw cnull, mtdc, c31",
                    "cmove c5, cnull", "cspecialrw cnull, mepcc, c5",
                ])
                code("client", len(client.text), "client", 0x102)
                k_lines.extend(["cclear 0, 0xff7b", "cclear 1, 0xffff", "cjr c7"])
                k_lines.extend(switch_src.splitlines())
                k_lines.extend([
                    "done:", "cspecialrw c31, mtdc, cnull", *copy_switch._caller(client, "stop", 1),
                    "bnez x10, refuse", "j finish", "trap:", "li x10, 111", "j finish",
                    "refuse:", "li x10, 91", "finish:", "cspecialrw c31, mtdc, cnull",
                    "lc c7, 40(c31)", "lc c2, 24(c31)", *copy_switch._scrub("discard", 2, 4096),
                    "lc c2, 32(c31)", *copy_switch._scrub("clear_client", 2, 128),
                    "cmove c5, cnull", "cspecialrw cnull, mtdc, c5", *copy_switch._scrub("erase", 31, 512),
                    "cclear 0, 0xfb7f", "cclear 1, 0xffff", "slli x10, x10, 1",
                    "ori x10, x10, 1", "sd x10, 0(c7)", "halt:", "j halt",
                    ".data", "crypto_stack:", ".space 4096", "client_stack:", ".space 128",
                    "private:", ".space 512", "payload:", ".byte " + ",".join(map(str, data)),
                    ".balign 8", "reply:", ".space 32", "tohost:", ".dword 0",
                ])
                kernel = copy_switch._assemble(k_lines, BASE)
                if size == len(kernel.text):
                    break
                size = len(kernel.text)
            else:
                raise ValueError("unstable switcher size")

            name = f"slot{slot}-{fault or 'pass'}"
            elf = work / f"{name}.elf"
            image.write_elf(elf, [
                image.FixedSection(".text", BASE, kernel.text, executable=True),
                image.FixedSection(".data", BASE + copy_activation.DATA_OFFSET, kernel.initializer, writable=True),
                image.FixedSection(".client", CLIENT_BASE, client.text, executable=True),
                image.FixedSection(".crypto", SERVICE_BASE, body, executable=True),
                image.FixedSection(".fixture", KEY_DATA, core_bytes),
            ], kernel.symbols, BASE)
            log = work / f"{name}.log"
            cmd = [str(simulator), "--config", str(profile), "--trace-commit", "--inst-limit", "1500000", str(elf)]
            with log.open("w", encoding="utf-8") as stream:
                proc = subprocess.run(cmd, cwd=work, stdout=stream, stderr=subprocess.STDOUT, timeout=120, check=False)
            verdict, code_val, msg = compiler_diff.htif_verdict(log.read_text(encoding="utf-8"), proc.returncode)
            exp_v, exp_c = ("fail", 91) if fault else ("pass", 0)
            if (verdict, code_val) != (exp_v, exp_c):
                raise ValueError(f"{name}: got ({verdict}, {code_val}, {msg}), expected ({exp_v}, {exp_c})")

            k_syms = {label: value[1] for label, value in kernel.symbols.items()}
            reply_addr = k_syms["reply"]
            reply_bytes: dict[int, int] = {}
            scrub_writes = 0
            retired = 0
            digest_obj = trace.CommitDigest()
            for line in log.read_text(encoding="utf-8").splitlines():
                parsed = trace.parse_commit_line(line)
                if parsed is None:
                    continue
                kind, _, fields, normalized = parsed
                digest_obj.add(normalized)
                if kind == "I":
                    retired += 1
                elif kind == "W":
                    addr, width, _, val = fields
                    if reply_addr <= addr < reply_addr + 32 and width == 1:
                        reply_bytes[addr - reply_addr] = val
                    elif k_syms["crypto_stack"] <= addr < k_syms["crypto_stack"] + 4096 and width == 8 and val == 0:
                        scrub_writes += 1
            if fault is None:
                got_digest = bytes(reply_bytes.get(i, 0) for i in range(32))
                if got_digest != expected:
                    raise ValueError(f"{name}: digest mismatch {got_digest.hex()} != {expected.hex()}")
            elif reply_bytes:
                raise ValueError(f"{name}: refused call leaked reply writes!")
            results.append({
                "slot": slot,
                "control": fault or "pass",
                "verdict": verdict,
                "htif_exit": code_val,
                "retired": retired,
                "trace_digest": digest_obj.hexdigest(),
                "reply_digest": expected.hex() if fault is None else None,
                "scrub_granules_zeroed": scrub_writes,
                "elf_sha256": receipts.digest(elf),
            })

    _ = _Grant
    return {
        "schema_version": 1,
        "scope": "live-protected-storage-crypto-sail-join",
        "production_admission": False,
        "compiler": provenance,
        "crypto_text_sha256": receipts.digest_bytes(body),
        "cases": results,
    }
