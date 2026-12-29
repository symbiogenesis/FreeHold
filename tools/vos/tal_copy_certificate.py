# SPDX-License-Identifier: Apache-2.0
"""Check the [copy block certificate](../admission/README.md#copy-block-certificates).

Only the producer searches for register states. This reader accepts typed
in-memory data and checks each block and each incoming obligation once.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from vos import tal_copy_decode as machine
from vos.receipts import digest_bytes

ABI_ENTRY_INIT_REGS: Final = frozenset({
    0, 1, 2, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
})
ABI_CALL_RETURN_REGS: Final = frozenset({
    0, 1, 2, 8, 9, 10, 11, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
})


@dataclass(frozen=True)
class Block:
    start: int
    end: int
    incoming: frozenset[int]
    outgoing: frozenset[int]
    kind: str
    targets: tuple[int, ...]


@dataclass(frozen=True)
class Certificate:
    base: int
    text_sha256: str
    entries: tuple[tuple[str, int], ...]
    blocks: tuple[Block, ...]


def _flow(pc: int, word: machine.Word) -> tuple[str, tuple[int, ...]]:
    if word.op in machine.BRANCH.values():
        return "branch", (pc + 4, word.args[-1])
    if word.op == "cjal":
        link, target = word.args
        if link == 0:
            return "jump", (target,)
        if link != 1 or target == pc + 4:
            raise ValueError(f"{pc:#x}: invalid direct call")
        return "call", (target, pc + 4)
    if word.op == "cjalr":
        if word.args != (0, 1, 0):
            raise ValueError(f"{pc:#x}: invalid indirect transfer")
        return "return", ()
    if word.op == "ebreak":
        return "guard", ()
    return "next", (pc + 4,)


def _valid(registers: frozenset[int]) -> bool:
    return (type(registers) is frozenset and 0 in registers and len(registers) <= 32
            and all(type(r) is int and 0 <= r < 32 for r in registers))


def _check_block(block: Block, code: dict[int, machine.Word]) -> None:
    live = block.incoming
    for pc in range(block.start, block.end, 4):
        word = code[pc]
        if missing := set(word.reads) - live:
            raise ValueError(f"{pc:#x}: read of uninitialized register(s) {sorted(missing)}")
        if word.dest:
            live = live | {word.dest}
        kind, targets = _flow(pc, word)
        if pc + 4 != block.end:
            if kind != "next":
                raise ValueError(f"{pc:#x}: transfer inside block")
        elif (block.kind != kind or block.targets != targets
              or any(type(addr) is not int for addr in block.targets)):
            raise ValueError(f"{pc:#x}: wrong {kind} edges")
    if live != block.outgoing:
        raise ValueError(f"{block.start:#x}: incorrect register transfer")


def verify(
    text: bytes, base: int, entries: Mapping[str, int], certificate: Certificate,
) -> dict[int, machine.Word]:
    """Validate an ordered partition and the initialization component of each edge."""
    if (type(certificate.base) is not int or certificate.base != base
            or certificate.text_sha256 != digest_bytes(text)
            or not entries or certificate.entries != tuple(sorted(entries.items()))
            or any(type(pc) is not int for _, pc in certificate.entries)
            or any(type(pc) is not int for pc in entries.values())):
        raise ValueError("copy certificate binding differs")
    code = machine.extent(text, base)
    end = base + len(text)
    blocks: dict[int, Block] = {}
    cursor = base
    for block in certificate.blocks:
        if (type(block.start) is not int or type(block.end) is not int
                or block.start != cursor or not cursor < block.end <= end or block.end % 4):
            raise ValueError(f"{cursor:#x}: bad block partition")
        if not _valid(block.incoming) or not _valid(block.outgoing):
            raise ValueError(f"{cursor:#x}: invalid register set")
        blocks[cursor] = block
        cursor = block.end
    if cursor != end:
        raise ValueError("incomplete block partition")

    # The compiler also emits private routines with their own stack prologues.
    # Unrooted cycles must not justify arbitrary initial register contents.
    roots = set(entries.values())
    for pc, word in code.items():
        if word.op == "cmove" and word.args[1] == 2:
            roots.add(pc)
        if word.op == "ebreak":
            guard = blocks.get(pc)
            if guard is None or guard.end != pc + 4 or guard.incoming != frozenset({0}):
                raise ValueError(f"{pc:#x}: expected isolated guard")
            _check_block(guard, code)
    for root in roots:
        if root not in blocks or code[root].op == "ebreak":
            raise ValueError(f"{root:#x}: entry must start a code block")
        if not blocks[root].incoming <= ABI_ENTRY_INIT_REGS:
            raise ValueError(f"{root:#x}: overclaimed ABI registers")

    pending = list(roots)
    seen: set[int] = set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        block = blocks[pc]
        _check_block(block, code)
        for index, target in enumerate(block.targets):
            if target not in blocks or code[target].op == "ebreak":
                raise ValueError(f"{pc:#x} -> {target:#x}: expected a code block")
            available = block.outgoing
            if block.kind == "call" and index == 1:
                available = available & ABI_CALL_RETURN_REGS
            if not blocks[target].incoming <= available:
                raise ValueError(f"{pc:#x} -> {target:#x}: unjustified entry registers")
            pending.append(target)
    if any(pc not in seen and code[pc].op != "ebreak" for pc in blocks):
        raise ValueError("unrooted code in copy certificate")
    return code
