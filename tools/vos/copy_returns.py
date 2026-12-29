# SPDX-License-Identifier: Apache-2.0
"""Check [linear return rights](../../docs/implementation/contracts/production-admission.md#return-rights-in-the-copy-export)
in both translated copy objects and the normal Sail traces.

This offline trial tracks direct stack slots, not general pointer aliases.
"""

from collections import Counter
from dataclasses import dataclass, replace
from typing import Any

from vos import composition_copy_activation as activation
from vos import copy_activation, dialect, encoding_sites, holdfast_packet_caller, trace
from vos.receipts import digest_bytes

_BRANCH = {"beq", "bne", "bltu", "bgeu"}
_WIDTH = {"sc": 8, "sd": 8, "sw": 4, "sb": 1, "lc": 8, "ld": 8, "lw": 4, "lwu": 4, "lbu": 1}
_OTHER = {"addi", "addiw", "addw", "andi", "amoswap.w.aqrl", "cincoffset", "cincoffsetimm",
          "cmove", "fence", "lui", "mul", "slli", "sltiu", "sltu", "srl", "srli", "sub", "subw", "xor", "xori"}
type Sites = dict[int, encoding_sites.Instruction]


@dataclass(frozen=True)
class _Context:
    """One link per activation. None in link_slot means the right lives in c1."""

    frame: int = 0
    saved_sp: int | None = None
    link_slot: int | None = None
    temporary: int | None = None


_ENTRY = _Context()


def _transfer(pc: int, state: _Context, instruction: encoding_sites.Instruction,
              *, registers: tuple[int, ...] | None = None) -> _Context:
    op, args = instruction
    if op == "cmove" and args[1] == 2:
        if state != _ENTRY or args[0] in (0, 1, 2):
            raise ValueError(f"{pc:#x}: invalid stack capture")
        return _Context(temporary=args[0])
    if state.temporary is not None and not state.frame:
        if op != "cincoffsetimm" or args[:2] != (2, 2) or args[2] >= 0 or args[2] % 16:
            raise ValueError(f"{pc:#x}: expected aligned stack allocation")
        return replace(state, frame=-args[2])
    if op == "sc" and args[0] == 1:
        if state.link_slot is not None:
            raise ValueError(f"{pc:#x}: duplicate live return right")
        if not state.frame or args[2] != 2 or args[1] not in (0, 8) or args[1] == state.saved_sp:
            raise ValueError(f"{pc:#x}: invalid link slot")
        return replace(state, link_slot=args[1])
    if state.temporary is not None:
        if (op != "sc" or args[0] != state.temporary or args[2] != 2
                or args[1] not in (0, 8) or args[1] == state.link_slot):
            raise ValueError(f"{pc:#x}: invalid parent stack spill")
        return replace(state, temporary=None, saved_sp=args[1])
    if op == "lc" and args[0] == 1:
        if args[2] != 2 or state.link_slot != args[1]:
            raise ValueError(f"{pc:#x}: reload lacks the live return slot")
        return replace(state, link_slot=None)
    if op == "lc" and args[0] == 2:
        if args[2] != 2 or state.saved_sp != args[1] or state.link_slot is not None:
            raise ValueError(f"{pc:#x}: parent stack or link not restored")
        return _ENTRY
    if op == "cjalr":
        if args != (0, 1, 0) or state != _ENTRY:
            raise ValueError(f"{pc:#x}: return lacks the live register right or restored stack")
        return state
    if op == "cjal":
        if args[0] not in (0, 1) or (args[0] == 1 and state.link_slot is None):
            raise ValueError(f"{pc:#x}: call clobbers a live register right")
        return state
    if op not in _WIDTH and op not in _BRANCH and op not in _OTHER:
        raise ValueError(f"{pc:#x}: unsupported return-trial opcode {op}")
    if registers is None:
        registers = tuple(value for value, slot in zip(args, dialect.TABLE[op].slots, strict=True)
                          if slot.kind == "reg")
    if 1 in registers:
        raise ValueError(f"{pc:#x}: undeclared use of link register")
    if 2 in registers:
        if op in _WIDTH and args[2] == 2 and args[0] != 2:
            offset, width = args[1], _WIDTH[op]
            if offset < 16 or offset % width or offset + width > state.frame:
                raise ValueError(f"{pc:#x}: access overlaps saved slots or leaves frame")
        elif not (op == "cincoffsetimm" and args[1] == 2 and args[0] != 2 and 16 <= args[2] < state.frame):
            raise ValueError(f"{pc:#x}: unexpected stack pointer use")
    return state


def _successors(pc: int, instruction: encoding_sites.Instruction) -> tuple[int, ...]:
    op, args = instruction
    if op == "cjalr":
        return ()
    if op == "cjal" and args[0] == 0:
        return (args[1],)
    if op in _BRANCH:
        return (pc + 4, args[-1])
    return (pc + 4,)


@dataclass(frozen=True)
class _Analysis:
    sites: Sites
    states: dict[int, _Context]
    bounds: dict[str, int]
    reachable: frozenset[int]
    private_roots: tuple[int, ...]


def _analyze(sites: Sites, entries: dict[str, int], limit: int, *,
             registers: dict[int, tuple[int, ...]] | None = None) -> _Analysis:
    """Check every incoming context. Use callee summaries only in callee-first order."""
    states: dict[int, _Context] = {}
    peaks: dict[int, int] = {}
    from_root: dict[int, set[int]] = {}
    prologues = {pc for pc, (op, args) in sites.items() if op == "cmove" and args[1] == 2}
    for root in sorted(prologues | set(entries.values())):
        visited: set[int] = set()
        reach: set[int] = set()
        pending = [(root, _ENTRY)]
        peak = 0
        returns = 0
        while pending:
            pc, state = pending.pop()
            if pc not in sites:
                raise ValueError(f"{pc:#x}: edge outside the copy body")
            if states.setdefault(pc, state) != state:
                raise ValueError(f"{pc:#x}: unequal predecessor contexts")
            if pc in visited:
                continue
            visited.add(pc)
            reach.add(pc)
            instruction = sites[pc]
            after = _transfer(pc, state, instruction, registers=None if registers is None else registers[pc])
            peak = max(peak, after.frame)
            op, args = instruction
            if op == "cjal" and args[0] == 1:
                child = args[1]
                if child not in peaks:
                    raise ValueError(f"{pc:#x}: call lacks an earlier checked callee")
                peak = max(peak, state.frame + peaks[child])
                reach.update(from_root[child])
            if op == "cjalr":
                returns += 1
            pending.extend((addr, after) for addr in _successors(pc, instruction))
        if not returns or peak > limit:
            raise ValueError(f"{root:#x}: no return or stack bound {peak} exceeds grant {limit}")
        peaks[root], from_root[root] = peak, reach
    if not entries or states.keys() != sites.keys():
        raise ValueError("incomplete copy instruction coverage")
    public = frozenset(pc for entry in entries.values() for pc in from_root[entry])
    return _Analysis(sites, states, {name: peaks[pc] for name, pc in entries.items()}, public,
                     tuple(sorted(prologues - public)))


def _decode(code: bytes, base: int, inventory: dict[str, Any]) -> Sites:
    decoded = encoding_sites.inspect_text(code, base, {})
    names = [op for op, _ in decoded.values()]
    if names != inventory["opcodes_by_word"] or Counter(names) != inventory["counts"]:
        raise ValueError("copy opcode inventory differs from executable bytes")
    end = inventory["body_bytes"]
    if (end <= 0 or end % 4 or not end < len(code) or len(code) - end != inventory["guard_bytes"]
            or any((op == "ebreak") != (pc >= base + end) for pc, (op, _) in decoded.items())):
        raise ValueError("copy executable guard differs")
    return {pc: instruction for pc, instruction in decoded.items() if pc < base + end}


@dataclass(frozen=True)
class _Invocation:
    top: int
    resume: int
    link: int


def _observe(analysis: _Analysis, base: int, code: bytes, layout: dict[str, Any], raw: bytes) -> dict[str, int]:
    """Match each executed edge and direct spill to its physical continuation and saved parent."""
    calls = layout["calls"]
    if tuple(call["entry"] for call in calls) != copy_activation.CALLS:
        raise ValueError("incomplete copy call sequence")
    stack = layout["slots"]["service_stack"]
    top = stack["base"] + stack["bytes"]
    frames: list[_Invocation] = []
    protected: set[int] = set()
    expected: tuple[int, ...] = ()
    visited: set[int] = set()
    index = peak = maximum_depth = spills = reloads = returns = 0
    for group in trace.instruction_groups(trace.iter_commit(raw.decode().splitlines())):
        _, address, word = group[0].split()
        pc = int(address, 16)
        if expected and pc not in expected:
            raise ValueError(f"{pc:#x}: wrong copy edge or return continuation")
        if not frames:
            expected = ()
            if index < len(calls) and pc == calls[index]["caller_pc"]:
                call = calls[index]
                index += 1
                link = call["link"]["packed"]
                if (call["link"]["cursor"] != pc + 4 or group[1:] != [f"X 1 1 {link:016X}"]
                        or int(word, 16) != dialect.encode("cjalr", [1, 1, 0], pc)):
                    raise ValueError("copy caller failed to establish its return right")
                frames.append(_Invocation(top, pc + 4, link))
                entry = layout["public_abi_addresses"][call["entry"]]
                if type(entry) is not int:
                    raise ValueError("invalid copy entry address")
                expected = (entry,)
            elif base <= pc < base + len(code):
                raise ValueError("copy code entered outside caller")
            continue

        frame = frames[-1]
        offset = pc - base
        if pc not in analysis.reachable or int.from_bytes(code[offset:offset + 4], "little") != int(word, 16):
            raise ValueError(f"{pc:#x}: retired word outside checked copy routes")
        visited.add(pc)
        op, args = analysis.sites[pc]
        state = analysis.states[pc]
        sp = frame.top - state.frame
        used = top - sp
        if used > analysis.bounds[calls[index - 1]["entry"]]:
            raise ValueError("copy execution exceeds static stack bound")
        peak, maximum_depth = max(peak, used), max(maximum_depth, len(frames))
        expected = _successors(pc, (op, args))
        if op == "cjal" and args[0] == 1:
            bits = activation._Grant(base, len(code), 10, pc + 4, holdfast_packet_caller._BACKWARD).bits()
            if group[1:] != [f"X 1 1 {bits:016X}"]:
                raise ValueError("bad nested link")
            frames.append(_Invocation(sp, pc + 4, bits))
            expected = (args[1],)
        elif op == "cjalr":
            expected = (frames.pop().resume,)
            returns += 1
        elif op in ("sc", "lc") and args[2] == 2 and args[1] in (0, 8):
            reg, slot, _ = args
            cell = sp + slot
            value = frame.link if reg == 1 else stack["packed"] + frame.top - stack["base"]
            effect = f"{cell:016X} 8 1 {value:016X}"
            if op == "sc":
                if cell in protected or group[1:] != [f"W {effect}"]:
                    raise ValueError(f"{pc:#x}: incorrect tagged spill")
                protected.add(cell)
                spills += int(reg == 1)
            else:
                if cell not in protected or group[1:] != [f"R {effect}", f"X {reg} 1 {value:016X}"]:
                    raise ValueError(f"{pc:#x}: incorrect tagged reload")
                protected.remove(cell)
                reloads += int(reg == 1)
        else:
            for line in group[1:]:
                if line.startswith("X 1 "):
                    raise ValueError("unexpected link register write")
                if line.startswith(("R ", "W ")) and (int(line.split()[1], 16) & ~7) in protected:
                    raise ValueError("indirect access to live copy spill")
    if expected or frames or protected or index != len(calls) or not spills or reloads != spills:
        raise ValueError("incomplete copy return history")
    return {"executed_sites": len(visited), "link_spills": spills, "link_reloads": reloads,
            "returns": returns, "peak_live_rights": maximum_depth, "peak_stack_bytes": peak}


def analyze(candidate: dict[str, Any], traces: dict[str, bytes]) -> dict[str, Any]:
    """Consume the exporter's checked bytes in memory, before publication."""
    code = bytes.fromhex(candidate["code"]["hex"])
    if digest_bytes(code) != candidate["code"]["sha256"] or set(traces) != {"lower", "upper"}:
        raise ValueError("incomplete translated copy inputs")
    first: _Analysis | None = None
    observed = {}
    for name in ("lower", "upper"):
        layout = candidate["layouts"][name]
        base = layout["service_base"]
        entries = {symbol: base + offset for symbol, offset in candidate["public_entry_offsets"].items()}
        if layout["public_abi_addresses"] != entries or digest_bytes(traces[name]) != layout["trace"]["sha256"]:
            raise ValueError("translated entry or trace differs")
        sites = _decode(code, base, candidate["service_words"])
        current = _analyze(sites, entries, layout["slots"]["service_stack"]["bytes"])
        if first is not None:
            delta = base - min(first.sites)
            if (not delta or first.bounds != current.bounds or
                    any(current.states[pc + delta] != state for pc, state in first.states.items())
                    or any(tuple(addr + delta for addr in _successors(pc, inst)) !=
                           _successors(pc + delta, sites[pc + delta]) for pc, inst in first.sites.items())):
                raise ValueError("translated return contexts differ")
        else:
            first = current
        observed[name] = _observe(current, base, code, layout, traces[name])
    if first is None:
        raise ValueError("missing copy object")
    return {"scope": "direct-stack-return-rights", "production_admission": False,
            "body_words": len(first.sites), "publicly_reachable_words": len(first.reachable),
            "other_prologue_offsets": [pc - min(first.sites) for pc in first.private_roots],
            "stack_bounds_bytes": first.bounds, "observations": observed}
