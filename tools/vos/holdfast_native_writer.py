# SPDX-License-Identifier: Apache-2.0
"""Exercise the four relocated LowByte calls under a bounded development caller."""

from pathlib import Path
from typing import Any, Final

from vos import asm, holdfast_native_link, holdfast_packet_placement, holdfast_pin, image, receipts
from vos import holdfast_packet_history as history
from vos.holdfast_native_link import _word

_OUTPUT: Final = asm.DATA_BASE + 128
_STACK: Final = asm.DATA_BASE + 1024
_VALUES: Final = (0, 0x0180FF7E, 0xFFFFFFFF)


def _caller(entry: int, value: int) -> tuple[list[int], int]:
    """Allocate separate save, overflow and output ranges. Keep the data root for HTIF."""
    base = asm.DATA_BASE
    if base % 4096 or base >> 32 or not 0 <= value < 1 << 32:
        raise ValueError("invalid writer data layout or input")
    words = [
        _word("lui", 5, base >> 13), _word("slli", 5, 5, 1),
        _word("csetaddr", 3, 1, 5),
        _word("cincoffsetimm", 2, 3, _STACK - base), _word("addi", 5, 0, 512), _word("csetbounds", 2, 2, 5),
        _word("lui", 5, 1), _word("addi", 5, 5, -2), _word("candperm", 2, 2, 5),
        _word("cincoffsetimm", 6, 2, 400), _word("cincoffsetimm", 8, 3, _OUTPUT - base),
        _word("candperm", 8, 8, 5), _word("addi", 5, 0, 16), _word("csetbounds", 8, 8, 5), _word("addi", 5, 0, 6),
        _word("candperm", 8, 8, 5), _word("addi", 9, 0, 3), _word("addi", 10, 0, 0),
    ]
    for byte in value.to_bytes(4, "big"):
        words.extend((_word("slli", 10, 10, 8), _word("addi", 10, 10, byte)))
    words.extend(_word("addi", reg, 0, reg) for reg in range(11, 32))
    pc = asm.TEXT_BASE + 4 * len(words)
    words.extend((_word("cjal", 1, entry, pc=pc), _word("addi", 5, 0, 1), _word("sd", 5, 0, 3)))
    return words, pc + 4


def _predict(parts: list[dict[str, Any]], value: int) -> tuple[bytes, list[str]]:
    """Decode the complete caller and writer, checking the observable contract on return."""
    entry = parts[1]["address"]
    caller, resume = _caller(entry, value)
    first = parts[0]["address"]
    code = {asm.TEXT_BASE + 4 * i: word for i, word in enumerate(caller)}
    for part in parts:
        for i, word in enumerate(part["words"]):
            pc = part["address"] + 4 * i
            if pc in code or pc % 4 or not first <= pc < first + 65536:
                raise ValueError("overlapping or misplaced writer fragment")
            code[pc] = word
    machine = history._Execution()
    decoder = history.Decoder()
    saved = {}
    stores = []
    returns = []
    records = []
    returned = False
    for _ in range(history._LIMIT):
        pc = machine.pc
        if pc == entry:
            saved = {r: machine.registers[r] for r in (1, 2, 6, *range(8, 30), 31)}
        if pc == first:
            returns.append(machine.registers[1])
        if pc == resume:
            if not saved or returned or any(machine.registers[r] != bits for r, bits in saved.items()):
                raise ValueError("writer changed a saved register or capability")
            if len(returns) != 4 or len(set(returns)) != 4 or not all(tag for tag, _ in returns):
                raise ValueError("writer did not call the leaf from four distinct sites")
            if machine.tags or any(machine.data.get(_STACK + i) != 0 for i in range(400) if i % 16 < 8 or i >= 384):
                raise ValueError("writer left a tagged or uncleared save slot")
            if stores != [f"W {_OUTPUT + 3 + i:016X} 1 0 {byte:02X}" for i, byte in enumerate(value.to_bytes(4, "little"))]:
                raise ValueError("writer stores differ from the little-endian word")
            returned = True
        if pc not in code:
            raise ValueError("writer transferred outside the linked fragments")
        op, args = decoder.decode(code[pc])
        effects = machine.step(op, args)
        records.extend((f"I {pc:016X} {code[pc]:08X}", *effects))
        for effect in effects:
            if effect.startswith(("R ", "W ")):
                address = int(effect.split()[1], 16)
                if not _STACK <= address < _STACK + 512:
                    if returned and effect == f"W {asm.DATA_BASE:016X} 8 0 0000000000000001":
                        return _elf(code, first, len(caller)), records
                    stores.append(effect)
    raise ValueError("writer did not terminate")


def _elf(code: dict[int, int], first: int, count: int) -> bytes:
    def text(name: str, start: int, stop: int) -> image.FixedSection:
        data = b"".join(code.get(pc, 0).to_bytes(4, "little") for pc in range(start, stop, 4))
        return image.FixedSection(name, start, data, executable=True)

    return image.elf_bytes([
        text(".text", asm.TEXT_BASE, asm.TEXT_BASE + 4 * count),
        image.FixedSection(".data", asm.DATA_BASE, bytes(2048), writable=True),
        text(".writer", first, max(code) + 4),
    ], {"_start": (".text", asm.TEXT_BASE), "tohost": (".data", asm.DATA_BASE)}, asm.TEXT_BASE)


def compare(root: Path, simulator: Path, parts: list[dict[str, Any]]) -> dict[str, str]:
    """Check actual Sail retirements against each predicted call using the packet tool identities."""
    pin = holdfast_pin.load_pin(root)
    producers = holdfast_pin._load_active_replay_json(
        root / holdfast_pin.EVIDENCE_REL, pin, "q25ba", "protected-history.json", {},
    )["producers"]
    simulator = simulator.resolve(strict=True)
    config = root / "model/config/verifiedos.json"

    def check_tools() -> None:
        for tool, path in (("simulator", simulator), ("configuration", config)):
            if receipts.digest(path) != producers[tool]["sha256"]:
                raise ValueError(f"writer {tool} differs from packet qualification")

    check_tools()
    expected = holdfast_native_link._image("copy_service", {"WriteU32": ["LowByte"] * 4})
    history._match(parts, expected["write_u32"], "linked writer instructions")
    results = {}
    for value in _VALUES:
        elf, records = _predict(parts, value)
        holdfast_packet_placement._execute(elf, simulator, config, records)
        results[f"{value:08x}"] = receipts.digest_bytes("\n".join(records).encode("ascii"))
    check_tools()
    return results
