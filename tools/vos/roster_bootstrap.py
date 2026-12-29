# SPDX-License-Identifier: Apache-2.0
"""Read the two [scalar development boot paths](../composer/README.md#single-image-scalar-replay)."""

from typing import Any

from vos import (
    asm,
    boot_crypto_target,
    compiler_diff,
    encoding_sites,
    image,
)
from vos import authenticated_kernel_boot as boot
from vos.receipts import digest_bytes
from vos.scalar_wiring import GrantReader


def _comparison(code: bytes, layout: boot._Payload, observation: dict[str, Any]) -> dict[str, int]:
    """Follow each comparator to the common stop or to the no-link kernel jump."""
    words = encoding_sites.inspect_text(code, boot.ENTRY, {})
    reader = GrantReader(boot.ENTRY, words)
    reader.expect("cmove", 4, 1)
    pairs = total = 0
    stops = set()
    for section, offset in zip(layout.sections, layout.offsets, strict=True):
        size = len(section.data)
        if not size:
            raise ValueError("empty installed region")
        reader.literal(5, section.addr, "load")
        reader.expect("csetaddr", 6, 4, 5)
        reader.literal(5, boot.SNAPSHOT + offset, "snapshot")
        reader.expect("csetaddr", 7, 4, 5)
        longs = size // 8 if section.addr % 8 == 0 else 0
        for count, width, op in ((longs, 8, "ld"), (size - 8 * longs, 1, "lbu")):
            if not count:
                continue
            reader.literal(8, count, "comparison length")
            loop = reader.pc
            reader.expect(op, 9, 0, 6)
            reader.expect(op, 10, 0, 7)
            match reader.word():
                case "bne", (9, 10, refusal):
                    pass
                case _:
                    raise ValueError("missing installed load rejection")
            reader.expect("bne", 9, 10, refusal)
            stops.add(refusal)
            reader.expect("cincoffsetimm", 6, 6, width)
            reader.expect("cincoffsetimm", 7, 7, width)
            reader.expect("addi", 8, 8, -1)
            reader.expect("bne", 8, 0, loop)
            pairs += count
            total += count * width
    if (observation["read_pairs"], observation["compared_bytes"]) != (pairs, total):
        raise ValueError("boot comparison coverage differs")
    reader.expect("cmove", 1, 4)
    reader.expect("auipcc", 7, 0)
    reader.literal(5, layout.entry, "kernel entry")
    reader.expect("csetaddr", 7, 7, 5)
    reader.expect("csealentry", 7, 7)
    for reg in range(2, 32):
        if reg != 7:
            reader.expect("cmove", reg, 0)
    jump = reader.pc
    reader.expect("cjalr", 0, 7, 0)
    reject = reader.pc
    for status in (90, 91):
        reader.literal(8, 2 * status + 1, "reject status")
        reader.expect("cjal", 0, reject + 20)
    if stops != {reader.pc}:
        raise ValueError("installed comparison bypasses load refusal")
    reader.literal(8, 187, "bad load status")
    reader.literal(5, layout.tohost, "HTIF")
    reader.expect("csetaddr", 6, 4, 5)
    reader.expect("sd", 8, 0, 6)
    reader.expect("cjal", 0, reader.pc)
    if reader.pc != boot.ENTRY + len(code):
        raise ValueError("unexpected code after boot stop")
    return {"jump": jump, "read_pairs": pairs, "compared_bytes": total}


def _arguments(code: bytes, signature: int, digest: int, jump: int,
               loads: dict[str, dict[str, Any]], header: bytes) -> dict[str, Any]:
    """Check both verifier invocations, the rounded bounds and all header guards."""
    reader = GrantReader(boot.ENTRY, encoding_sites.inspect_text(code, boot.ENTRY, {}))
    grants = {}

    def argument(role: str, register: int, mask: int) -> None:
        load = loads[role]
        base, size = load["address"], load["bytes"]
        extent = 1 << (size - 1).bit_length()
        if not 0 < size <= extent or base % extent or base + extent > boot.LIMIT:
            raise ValueError(f"invalid verifier {role} extent")
        if any(other != role and base < row["address"] + row["bytes"] and row["address"] < base + extent
               for other, row in loads.items()):
            raise ValueError(f"rounded verifier {role} authority reaches another load")
        reader.literal(5, base, role)
        reader.expect("csetaddr", register, 4, 5)
        reader.literal(5, extent, role + " extent")
        reader.expect("csetbounds", register, register, 5)
        if role == "stack":
            reader.expect("cincoffset", 2, 2, 5)
        reader.literal(5, mask, role + " permissions")
        grants[role] = {"pc": reader.pc, "register": register, "mask": mask, "base": base,
                        "bytes": extent, "object_bytes": size, "excess_bytes": extent - size}
        reader.expect("candperm", register, register, 5)
        if role != "stack":
            reader.literal(register + 1, size, role + " supplied length")

    reader.expect("cmove", 4, 1)
    argument("stack", 2, 0xffe)
    argument("public_key", 10, 3)
    argument("header", 12, 3)
    reader.expect("cmove", 14, 0)
    reader.literal(15, 0, "context")
    argument("signature", 16, 3)
    reader.expect("cjal", 1, signature)
    reader.expect("bne", 10, 0, jump + 4)
    argument("digest", 10, 7)
    argument("snapshot", 12, 3)
    reader.expect("cjal", 1, digest)
    for register, role in ((6, "header"), (7, "digest")):
        reader.literal(5, loads[role]["address"], role)
        reader.expect("csetaddr", register, 4, 5)
    for offset in range(0, 32, 8):
        reader.expect("ld", 5, offset, 6)
        reader.literal(8, int.from_bytes(header[offset:offset + 8], "little"), "signed header")
        reader.expect("bne", 5, 8, jump + 12)
        reader.expect("ld", 5, 32 + offset, 6)
        reader.expect("ld", 8, offset, 7)
        reader.expect("bne", 5, 8, jump + 12)
    if reader.pc != boot.ENTRY + len(code):
        raise ValueError("unexpected verifier operations before load comparison")
    return grants


def _verifier(code: bytes, comparison: bytes, verifier: str, jump: int,
              loads: dict[str, dict[str, Any]], header: bytes) -> dict[str, Any]:
    """Bind the verifier calls and rejects to the suffix shared by both boot paths."""
    suffix = comparison[4:]
    offset = code.find(suffix)
    if (offset <= 4 or offset % 4 or code.count(suffix) != 1 or code[:4] != comparison[:4]):
        raise ValueError("target wrapper does not share the traced comparison and handoff")
    start = boot.ENTRY + offset + len(suffix)
    program = asm.Assembler(compiler_diff.normalize(verifier), text_base=start)
    (compiled, data), _, _ = program.assemble()
    if data.data or compiled.addr != start or code[start - boot.ENTRY:] != compiled.data:
        raise ValueError("installed boot verifier differs from staged code")
    targets = [program.symbols[name] for name in ("main", "vos_shake256")]
    if any(not start <= target < boot.ENTRY + len(code) for target in targets):
        raise ValueError("incorrect installed verifier calls")
    target_jump = jump + offset - 4
    grants = _arguments(code[:offset], targets[0], targets[1], target_jump, loads, header)
    return {"jump": target_jump, "signature_check": targets[0], "digest": targets[1],
            "comparison": boot.ENTRY + offset, "verifier_bytes": len(compiled.data), "grants": grants}


def inspect(report: dict[str, Any], layout: boot._Payload, payload: bytes,
            captured: bytes, target: bytes, verifier: str) -> dict[str, Any]:
    """Require the same physical payload and separate, closed bootstrap loads in each image."""
    auth = report["installation"]["authentication"]
    extra = {
        "stack": (boot.STACK, True, bytes(boot_crypto_target.STACK_BYTES)),
        "digest": (boot.BUFFER, True, bytes(32)),
        "public_key": (boot.PUBLIC, False, bytes.fromhex(auth["signer"]["root"])),
        "signature": (boot.SIGNATURE, False, bytes.fromhex(auth["signature"])),
        "header": (boot.PREFIX, False, bytes.fromhex(auth["message"])),
    }
    paths: dict[str, Any] = {}
    codes = []
    for mode, blob in (("trace", captured), ("verification", target)):
        loads = image.read_fixed_loads(blob)
        remaining = {load.address: load for load in loads.segments}
        if loads.entry != boot.ENTRY or len(remaining) != len(loads.segments):
            raise ValueError("wrong M-mode entry or duplicate load")
        for section in layout.sections:
            if remaining.pop(section.addr, None) != image.LoadSegment(section.addr, section.p_flags, section.data):
                raise ValueError(f"bootstrap changes {section.name}")
        text = remaining.get(boot.ENTRY)
        if text is None or text.flags != image.PF_R | image.PF_X:
            raise ValueError("missing bootstrap code")
        codes.append(text.data)
        expected = {"snapshot": (boot.SNAPSHOT, False, payload)}
        if mode == "verification":
            expected.update(extra)
        if len(remaining) != len(expected) + 1:
            raise ValueError("unexpected bootstrap load population")
        records = {}
        for name, (base, write, data) in expected.items():
            flags = image.PF_R | (image.PF_W if write else 0)
            if remaining.get(base) != image.LoadSegment(base, flags, data):
                raise ValueError(f"incorrect {mode} bootstrap {name}")
            records[name] = {"address": base, "bytes": len(data), "flags": flags, "sha256": digest_bytes(data)}
        paths[mode] = {"image_sha256": digest_bytes(blob), "entry": text.address, "text_hex": text.data.hex(),
                       "text_sha256": digest_bytes(text.data), "loads": records}
    comparison, checked = codes
    witness = _comparison(comparison, layout, report["observations"]["comparison"])
    paths["trace"].update(witness)
    paths["verification"].update(_verifier(checked, comparison, verifier, witness["jump"],
                                           paths["verification"]["loads"], extra["header"][2]))
    return {"paths": paths, "kernel_entry": layout.entry, "broad_reset_authority": True,
            "production_firmware": False, "target_bootstrap_is_traced": False}
