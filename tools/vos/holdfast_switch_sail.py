# SPDX-License-Identifier: Apache-2.0
"""Run the packet save, reload and scrub words on Sail under a privileged development caller."""

from pathlib import Path
from typing import Final

from vos import asm, dialect, holdfast_packet_placement, holdfast_pin, image, receipts
from vos import holdfast_packet_history as history
from vos import holdfast_packet_switch as switch

_BASE: Final = asm.DATA_BASE + 256
_MASKS: Final = {
    "even": frozenset(range(2, 31, 2)),
    "odd": frozenset(range(1, 31, 2)),
    "sentry": frozenset(switch._BANK),
}


def _predict(case: str) -> tuple[bytes, list[str]]:
    """Prepare a separate ELF with stale tagged slots and a known register file."""
    tagged = _MASKS[case]
    machine = history._Execution()
    decoder = history.Decoder()
    block = switch.Switch(decoder, _BASE)
    code = bytearray()
    records: list[str] = []
    mtdc = dialect.SCRS["mtdc"]
    private = 0

    def emit(op: str, args: list[int]) -> None:
        nonlocal private
        pc = asm.TEXT_BASE + len(code)
        if pc != machine.pc:
            raise ValueError("packet switch left straight-line code")
        word = dialect.encode(op, args, pc)
        code.extend(word.to_bytes(4, "little"))
        records.append(f"I {pc:016X} {word:08X}")
        name, operands = decoder.decode(word)
        if name == "cspecialrw" and operands == [0, mtdc, 31] and not private:
            private = machine._tagged(31)
            records.append(f"S {mtdc} 1 {private:016X}")
            machine.pc += 4
        elif name == "cspecialrw" and operands == [31, mtdc, 0] and private:
            records.extend(machine._set(31, 1, private))
            machine.pc += 4
        else:
            records.extend(machine.step(name, operands))

    def data_address() -> None:
        emit("lui", [5, asm.DATA_BASE >> 13])
        emit("slli", [5, 5, 1])

    data_address()
    emit("csetaddr", [31, 1, 5])
    emit("cincoffsetimm", [31, 31, _BASE - asm.DATA_BASE])
    emit("addi", [5, 0, switch._SIZE])
    emit("csetbounds", [31, 31, 5])
    emit("lui", [5, 1])
    emit("addi", [5, 5, -2])
    emit("candperm", [31, 31, 5])
    emit("cspecialrw", [0, mtdc, 31])
    if private != block.window:
        raise ValueError("packet switch private capability differs")
    for offset in range(0, switch._SIZE, 8):
        emit("sc", [31, offset, 31])

    # Keep a data root for the host verdict. Both alternating masks exercise
    # each slot once as a scalar and once as a capability.
    root_reg = 2 if 2 in tagged else 1
    if root_reg == 2:
        emit("cmove", [2, 1])
    for r in switch._BANK:
        if r == root_reg:
            continue
        if r == 1 and case == "sentry":
            emit("cjal", [1, machine.pc + 4])
        elif r in tagged:
            emit("cincoffsetimm", [r, root_reg, 8*r])
        else:
            emit("addi", [r, 0, -r])
    saved = machine.registers.copy()
    if {r for r in switch._BANK if saved[r][0]} != tagged or machine.tags != block.slots:
        raise ValueError("packet switch starting tags differ")
    for r in switch._BANK:
        emit(*block.save[r][saved[r][0]])
    for operation in block.clear:
        emit(*operation)
    if any(machine.registers[r] != (0, 0) for r in range(32)):
        raise ValueError("packet switch register clear differs")
    for r in range(1, 32):
        emit("addi", [r, 0, r])
    emit("cspecialrw", [31, mtdc, 0])
    for r in switch._BANK:
        emit(*block.load[r][saved[r][0]])
    for operation in block.scrub:
        emit(*operation)
    if machine.registers != saved:
        raise ValueError("packet switch bank restoration differs")
    if machine.data != block.empty or machine.tags:
        raise ValueError("packet switch erased window differs")
    for offset in range(0, switch._SIZE, 8):
        emit("lc", [5, offset, 31])
        if machine.registers[5] != (0, 0):
            raise ValueError("packet switch readback found residual authority or data")
    data_address()
    emit("csetaddr", [3, root_reg, 5])
    emit("addi", [5, 0, 1])
    emit("sd", [5, 0, 3])
    elf = image.elf_bytes([
        image.FixedSection(".text", asm.TEXT_BASE, bytes(code), executable=True),
        image.FixedSection(".data", asm.DATA_BASE, bytes(512), writable=True),
    ], {"_start": (".text", asm.TEXT_BASE), "tohost": (".data", asm.DATA_BASE)}, asm.TEXT_BASE)
    return elf, records


def compare(root: Path, simulator: Path) -> dict[str, str]:
    """Bind the simulator and configuration to the protected histories and check every retirement."""
    pin = holdfast_pin.load_pin(root)
    producers = holdfast_pin._load_active_replay_json(
        root / holdfast_pin.EVIDENCE_REL, pin, "q25ba", "protected-history.json", {},
    )["producers"]
    simulator = simulator.resolve(strict=True)
    config = root / "model/config/verifiedos.json"

    def check_inputs() -> None:
        for name, path in (("simulator", simulator), ("configuration", config)):
            if receipts.digest(path) != producers[name]["sha256"]:
                raise ValueError(f"switch {name} differs from packet qualification")

    check_inputs()
    digests = {}
    for case in _MASKS:
        elf, expected = _predict(case)
        records = holdfast_packet_placement._execute(elf, simulator, config, expected)
        digests[case] = receipts.digest_bytes("\n".join(records).encode("ascii"))
    check_inputs()
    return digests
