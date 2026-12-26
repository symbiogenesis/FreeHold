# SPDX-License-Identifier: Apache-2.0
"""Independent installed-byte RV64+CHERI decoder and structural CHERI-TAL preflight for copy-service.

Supplies the first-member instruction-population census and concrete structural CFG
checks requested by [the production admission contract](../../docs/implementation/contracts/production-admission.md#first-case-eligibility-and-consumer-disposition)
for `R-18-018(b)`. Decodes raw executable bytes directly via [encoding_sites.py](encoding_sites.py)
without trusting assembler text. Keeps `production_admission: false` and
`tal_metatheory_proved: false` until the full pinned TAL judgment and soundness theorem land.
"""

from collections import Counter, deque
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import composition_copy_member, dialect, encoding_sites
from vos.receipts import digest_bytes

SCOPE: Final = "structural-tal-copy-preflight"

FORBIDDEN_CONTAINED_OPS: Final = frozenset({
    "cspecialrw",
    "csrrw",
    "csrrs",
    "csrrc",
    "csrrwi",
    "csrrsi",
    "csrrci",
    "mret",
    "sret",
    "uret",
    "ecall",
    "wfi",
    "fence.i",
    "sfence.vma",
    "hfence.gvma",
    "hfence.vvma",
})

BRANCH_OPS: Final = frozenset({"beq", "bne", "blt", "bge", "bltu", "bgeu"})
JUMP_OPS: Final = frozenset({"cjal", "jal"})
INDIRECT_JUMP_OPS: Final = frozenset({"cjalr", "jalr"})
MEMORY_LOAD_OPS: Final = frozenset({
    "lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", "lc",
    "clb", "clh", "clw", "cld", "clbu", "clhu", "clwu", "clc",
})
MEMORY_STORE_OPS: Final = frozenset({"sb", "sh", "sw", "sd", "sc", "csb", "csh", "csw", "csd", "csc"})
CAPABILITY_OPS: Final = frozenset({
    "auipcc", "cincoffset", "cincoffsetimm", "csetbounds", "csetboundsimm", "csetaddr",
    "cgetaddr", "cgetbase", "cgetlen", "cgetperm", "cgettag", "cgettype", "cgetflags",
    "candperm", "cmove", "csealentry", "ccleartag", "cjal", "cjalr", "lc", "sc",
    "clc", "csc", "csub", "ctestsubset", "cseqx", "csetequalexact",
    "croundrepresentablelength", "crepresentablealignmentmask", "cspecialrw",
})

ABI_ENTRY_INIT_REGS: Final = frozenset({
    0, 1, 2, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
})
ABI_CALL_RETURN_REGS: Final = frozenset({
    0, 1, 2, 8, 9, 10, 11, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
})


class TalCheckError(ValueError):
    """Raised when an installed binary fails independent decoding or structural TAL checks."""


@dataclass(frozen=True)
class RegUse:
    reads: frozenset[int]
    writes: frozenset[int]


def _classify_reg_use(name: str, operands: tuple[int, ...]) -> RegUse:
    """Extract read and written architectural register indices from a decoded instruction."""
    row = dialect.TABLE[name]
    reads: set[int] = set()
    writes: set[int] = set()
    slot_names = [slot.name for slot in row.slots]

    if name in MEMORY_STORE_OPS:
        for slot, val in zip(row.slots, operands, strict=True):
            if slot.kind in ("reg", "mem0") or (slot.kind == "mem" and slot.name.startswith(("c", "r"))):
                reads.add(val)
        return RegUse(frozenset(reads), frozenset())

    if name in BRANCH_OPS:
        for slot, val in zip(row.slots, operands, strict=True):
            if slot.kind == "reg":
                reads.add(val)
        return RegUse(frozenset(reads), frozenset())

    if name in ("ebreak", "fence", "fence.t"):
        return RegUse(frozenset(), frozenset())

    for idx, (slot, val) in enumerate(zip(row.slots, operands, strict=True)):
        if slot.kind == "reg":
            if idx == 0 and (slot_names[0] in ("rd", "cd") or slot_names[0].endswith("d")):
                if val != 0:
                    writes.add(val)
            else:
                reads.add(val)
        elif slot.kind == "mem0" or (slot.kind == "mem" and slot.name.startswith(("c", "r"))):
            reads.add(val)
    return RegUse(frozenset(reads), frozenset(writes))


def _successors(pc: int, name: str, operands: tuple[int, ...], end: int) -> tuple[int, ...]:
    """Compute static intra-section control-flow successors for a decoded instruction."""
    nxt = pc + 4
    if name in BRANCH_OPS:
        target = operands[-1]
        return (nxt, target)
    if name in JUMP_OPS:
        rd = operands[0]
        target = operands[1]
        if rd == 0:
            return (target,)
        return (target, nxt)
    if name in INDIRECT_JUMP_OPS:
        rd = operands[0]
        rs1 = operands[1]
        if rd == 0 and rs1 == 1:
            return ()
        if rd != 0:
            return (nxt,)
        return ()
    if name == "ebreak":
        return ()
    return (nxt,) if nxt < end else ()


def check_installed_bytes(
    text: bytes,
    base: int,
    entries: Mapping[str, int],
    *,
    allow_unreachable_ebreak: bool = True,
) -> dict[str, Any]:
    """Independently decode raw installed bytes and verify structural CHERI-TAL invariants."""
    if not text or len(text) % 4 != 0 or base % 4 != 0:
        raise TalCheckError("installed text must be nonempty and 4-byte aligned")
    if not entries:
        raise TalCheckError("installed binary must declare at least one public entry point")
    end = base + len(text)
    for label, addr in entries.items():
        if not (base <= addr < end) or (addr - base) % 4 != 0:
            raise TalCheckError(f"entry {label!r} at {addr:#x} lies outside aligned text [{base:#x}, {end:#x})")

    try:
        sites = encoding_sites.inspect_text(text, base, {})
    except ValueError as error:
        raise TalCheckError(f"independent decode failed: {error}") from error

    reachable: set[int] = set()
    worklist: deque[int] = deque(sorted(set(entries.values())))
    cfg_edges: dict[int, tuple[int, ...]] = {}
    predecessors: dict[int, set[int]] = {pc: set() for pc in sites}

    while worklist:
        pc = worklist.popleft()
        if pc in reachable:
            continue
        if pc not in sites:
            raise TalCheckError(f"control-flow target {pc:#x} escapes text [{base:#x}, {end:#x})")
        reachable.add(pc)
        name, operands = sites[pc]
        if name in FORBIDDEN_CONTAINED_OPS:
            raise TalCheckError(f"{pc:#x}: forbidden privileged/system instruction `{name}` in contained service")
        if name == "ebreak":
            raise TalCheckError(f"{pc:#x}: reachable `ebreak` trap instruction from declared entry")
        succs = _successors(pc, name, operands, end)
        for target in succs:
            if target not in sites:
                raise TalCheckError(f"{pc:#x}: `{name}` target {target:#x} escapes installed text")
            predecessors[target].add(pc)
            if target not in reachable:
                worklist.append(target)
        cfg_edges[pc] = succs

    unreachable_ops: Counter[str] = Counter()
    for pc, (name, _) in sites.items():
        if pc in reachable:
            continue
        if name in FORBIDDEN_CONTAINED_OPS:
            raise TalCheckError(f"{pc:#x}: forbidden privileged/system instruction `{name}` in text padding")
        if name == "ebreak" and not allow_unreachable_ebreak:
            raise TalCheckError(f"{pc:#x}: unexpected `ebreak` in installed text")
        unreachable_ops[name] += 1

    all_regs = frozenset(range(32))
    checked_entries: dict[str, dict[str, int]] = {}
    for label, entry_pc in sorted(entries.items()):
        sub_reach: set[int] = set()
        queue: deque[int] = deque([entry_pc])
        while queue:
            cur = queue.popleft()
            if cur in sub_reach:
                continue
            sub_reach.add(cur)
            for nxt in cfg_edges.get(cur, ()):
                if nxt not in sub_reach:
                    queue.append(nxt)

        in_init: dict[int, frozenset[int]] = dict.fromkeys(sub_reach, all_regs)
        out_init: dict[tuple[int, int], frozenset[int]] = {}
        in_init[entry_pc] = ABI_ENTRY_INIT_REGS

        changed = True
        iterations = 0
        max_iterations = max(64, 4 * len(sub_reach))
        while changed:
            changed = False
            iterations += 1
            if iterations > max_iterations:
                raise TalCheckError(f"entry {label!r}: write-before-read dataflow did not converge")
            for pc in sorted(sub_reach):
                if pc == entry_pc:
                    incoming = ABI_ENTRY_INIT_REGS
                else:
                    preds = [p for p in predecessors[pc] if p in sub_reach and (p, pc) in out_init]
                    if not preds:
                        incoming = ABI_ENTRY_INIT_REGS
                    else:
                        incoming = all_regs
                        for p in preds:
                            incoming = incoming & out_init[(p, pc)]
                if incoming != in_init[pc]:
                    in_init[pc] = incoming
                    changed = True
                name, operands = sites[pc]
                use = _classify_reg_use(name, operands)
                for succ in cfg_edges.get(pc, ()):
                    if name in JUMP_OPS and operands[0] != 0:
                        if succ == operands[1]:
                            # Callee receives caller's live argument registers + link register.
                            edge_val = incoming | frozenset({operands[0]})
                        else:
                            # Caller return edge preserves callee-saved + return registers.
                            edge_val = incoming & ABI_CALL_RETURN_REGS
                    elif name in INDIRECT_JUMP_OPS and operands[0] != 0:
                        edge_val = incoming & ABI_CALL_RETURN_REGS
                    else:
                        edge_val = incoming | use.writes
                    if out_init.get((pc, succ)) != edge_val:
                        out_init[(pc, succ)] = edge_val
                        changed = True

        for pc in sorted(sub_reach):
            name, operands = sites[pc]
            use = _classify_reg_use(name, operands)
            uninit = sorted(reg for reg in use.reads if reg not in in_init[pc])
            if uninit:
                raise TalCheckError(
                    f"entry {label!r} at {pc:#x} (`{name}`): read of uninitialized register(s) {uninit}")
            if name in INDIRECT_JUMP_OPS and operands[0] == 0 and operands[1] == 1 and 1 not in in_init[pc]:
                raise TalCheckError(f"entry {label!r} at {pc:#x}: return via uninitialized `c1`")
        checked_entries[label] = {
            "entry": entry_pc,
            "reachable_instructions": len(sub_reach),
            "dataflow_iterations": iterations,
        }

    mnemonic_counts = Counter(name for name, _ in sites.values())
    reachable_counts = Counter(sites[pc][0] for pc in reachable)
    return {
        "schema_version": 1,
        "scope": SCOPE,
        "production_admission": False,
        "tal_metatheory_proved": False,
        "base": base,
        "text_bytes": len(text),
        "text_sha256": digest_bytes(text),
        "word_count": len(sites),
        "reachable_words": len(reachable),
        "unreachable_words": len(sites) - len(reachable),
        "unreachable_ops": dict(sorted(unreachable_ops.items())),
        "unique_mnemonics": sorted(mnemonic_counts),
        "mnemonic_counts": dict(sorted(mnemonic_counts.items())),
        "reachable_mnemonic_counts": dict(sorted(reachable_counts.items())),
        "capability_ops": sorted(op for op in mnemonic_counts if op in CAPABILITY_OPS),
        "memory_ops": sorted(op for op in mnemonic_counts if op in (MEMORY_LOAD_OPS | MEMORY_STORE_OPS)),
        "branch_ops": sorted(op for op in mnemonic_counts if op in (BRANCH_OPS | JUMP_OPS | INDIRECT_JUMP_OPS)),
        "entries": checked_entries,
    }


def check_copy_service(root: Path, placement: str = "lower") -> dict[str, Any]:
    """Recover the qualified standalone copy-service bytes and run the structural TAL check."""
    inputs: dict[Path, bytes] = {}
    report, producer = composition_copy_member._recover(root, inputs)
    member = composition_copy_member._assemble(report, producer, placement)
    entry = int(member.details["entry"])
    public = {name: int(addr) for name, addr in member.details["public_abi_addresses"].items()}
    entries = {"_start": entry, **public}
    result = check_installed_bytes(member.text, entry, entries)
    result["member"] = "copy-service"
    result["placement"] = placement
    return result
