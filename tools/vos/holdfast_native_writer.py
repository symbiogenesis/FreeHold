# SPDX-License-Identifier: Apache-2.0
"""Exercise the relocated word writer and nested call under bounded development callers."""

from pathlib import Path
from typing import Any, Final

from vos import asm, holdfast_native_link, holdfast_packet_placement, holdfast_pin, image, receipts
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_history as history
from vos.holdfast_native_link import _word

_OUTPUT: Final = asm.DATA_BASE + 128
_STACK: Final = asm.DATA_BASE + 1024
_VALUES: Final = (0, 0x0180FF7E, 0xFFFFFFFF)
_NESTED_ENTRY: Final = asm.TEXT_BASE + 0x10000
_NESTED_PATH: Final = (*range(5), *range(12, 17), *range(23, 28), *range(17, 23), *range(5, 11))


def _grants(frame: int, length: int, permissions: int) -> list[int]:
    """Keep the data root for HTIF and derive a bounded stack and a separate pointer."""
    base = asm.DATA_BASE
    if base % 4096 or base >> 32:
        raise ValueError("invalid caller data layout")
    return [
        _word("lui", 5, base >> 13), _word("slli", 5, 5, 1),
        _word("csetaddr", 3, 1, 5),
        _word("cincoffsetimm", 2, 3, _STACK - base), _word("addi", 5, 0, 512), _word("csetbounds", 2, 2, 5),
        _word("lui", 5, 1), _word("addi", 5, 5, -2), _word("candperm", 2, 2, 5),
        _word("cincoffsetimm", 6, 2, frame), _word("cincoffsetimm", 8, 3, _OUTPUT - base),
        _word("candperm", 8, 8, 5), _word("addi", 5, 0, length), _word("csetbounds", 8, 8, 5),
        _word("addi", 5, 0, permissions), _word("candperm", 8, 8, 5),
    ]


def _caller(entry: int, value: int) -> tuple[list[int], int]:
    """Allocate separate save, overflow and output ranges for the word writer."""
    if not 0 <= value < 1 << 32:
        raise ValueError("invalid writer input")
    words = [*_grants(400, 16, 6), _word("addi", 9, 0, 3), _word("addi", 10, 0, 0)]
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


def _predict_nested(words: list[int]) -> tuple[bytes, list[str], str]:
    """Run the two-level call up to its stop PC. Only the fragment contributes to its digest."""
    entry = _NESTED_ENTRY
    setup = [
        *_grants(0, 8, 2), _word("cincoffsetimm", 2, 2, 16), _word("cincoffsetimm", 8, 8, 2),
        _word("addi", 9, 0, 7), _word("addi", 4, 0, 1),
    ]
    setup.append(_word("cjal", 0, entry, pc=asm.TEXT_BASE + 4 * len(setup)))
    code = {asm.TEXT_BASE + 4 * i: word for i, word in enumerate(setup)}
    code.update({entry + 4 * i: word for i, word in enumerate(words)})
    # StageDispatch stops before word 11. Use that otherwise unexecuted NOP for the host exit.
    if len(words) != 28 or words[11] != _word("addi", 0, 0, 0):
        raise ValueError("unexpected nested stop word or extent")
    stop = entry + 44
    code[stop] = _word("sd", 4, 0, 3)
    machine = history._Execution()
    decoder = history.Decoder()
    records = []

    def retire(pc: int) -> None:
        if machine.pc != pc:
            raise ValueError(f"nested call path differs at {pc:#x}")
        word = code[pc]
        effects = machine.step(*decoder.decode(word))
        records.extend((f"I {pc:016X} {word:08X}", *effects))

    for i in range(len(setup)):
        retire(asm.TEXT_BASE + 4 * i)
    start = len(records)
    regs = machine.registers
    stack = caller._data_capability(_STACK, 512, caller._STACK)
    pointer = (1, caller._data_capability(_OUTPUT, 8, 1) + 2)
    if regs[8] != pointer or regs[9] != (0, 7):
        raise ValueError("nested caller arguments differ")
    for index in _NESTED_PATH:
        if index in (12, 23, 27, 22):
            resume = entry + (68 if index in (23, 27) else 20)
            if regs[1] != (1, caller._DEVELOPMENT_PCC | caller._BACKWARD | resume):
                raise ValueError("nested call link or return tag differs")
        # The leaf starts above the parent's saves and its two control capabilities.
        sp = 64 if index in (16, 17) or index >= 23 else 16
        frame = 48 if 15 <= index <= 18 or index >= 23 else 0
        if regs[2] != (1, stack + sp) or regs[6] != (1, stack + frame):
            raise ValueError("nested stack depth or frame cursor differs")
        retire(entry + 4 * index)
    if regs[2] != (1, stack + 16) or regs[6] != (1, stack) or regs[8] != pointer or regs[9] != pointer:
        raise ValueError("nested register restoration or returned pointer differs")
    cleared = {_STACK + 16 + slot + i: 0 for slot in (0, 16, 32, 40, 48) for i in range(8)}
    if machine.tags or machine.data != cleared:
        raise ValueError("nested save slots uncleared or unexpected memory effect")
    digest = receipts.digest_bytes("\n".join(records[start:]).encode("ascii"))
    retire(stop)
    return _elf(code, entry, len(setup)), records, digest


def compare(
    root: Path, simulator: Path, parts: list[dict[str, Any]], nested: list[int],
) -> tuple[dict[str, str], str]:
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
    history._match(nested, holdfast_native_link._nested(), "nested instructions")
    results = {}
    for value in _VALUES:
        elf, records = _predict(parts, value)
        holdfast_packet_placement._execute(elf, simulator, config, records)
        results[f"{value:08x}"] = receipts.digest_bytes("\n".join(records).encode("ascii"))
    elf, records, digest = _predict_nested(nested)
    holdfast_packet_placement._execute(elf, simulator, config, records)
    check_tools()
    return results, digest
