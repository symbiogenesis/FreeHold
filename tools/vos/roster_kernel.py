# SPDX-License-Identifier: Apache-2.0
"""Inspect the [trusted scalar lifecycle consumer](../../docs/implementation/contracts/boot-roster.md#2a-scalar-integration-and-producer-joins)."""

from typing import TYPE_CHECKING, Any, Final

from vos import (
    asm,
    composition,
    dialect,
    encoding_sites,
    lifecycle_target,
    tal_copy_checker,
)
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

    from vos import image, roster_target


# In physical order. Calls into the consumer are separate from supervisor entry.
_CALLS: Final = (
    "vos_kernel_effect_init", "vos_join_bind", "vos_kernel_lifecycle_prepare",
    "vos_kernel_lifecycle_start_finish", "vos_kernel_lifecycle_mask", "vos_join_resident",
    "vos_kernel_lifecycle_retire_finish", "vos_kernel_lifecycle_acknowledge",
    "vos_kernel_lifecycle_published", "vos_join_outcome", "vos_join_dispatchable",
    "vos_kernel_lifecycle_fault",
)


def _adapter(text: image.FixedSection, first: int, functions: dict[str, int],
             symbols: dict[str, int]) -> list[dict[str, int | str]]:
    """Refuse calls to internal labels, exits to padding and extra indirect paths."""
    dispatch = symbols["lifecycle_service_dispatch"] + 5 * 4
    restore = symbols["vos_restore_dispatch"]
    sites = encoding_sites.inspect_text(text.data[:first - text.addr], text.addr, {
        restore: ("mret", ()), dispatch: ("cjalr", (0, 20, 0)),
        first - 4: ("cjal", (0, first - 4)),
    })
    calls = []
    for pc, (op, args) in sites.items():
        if op == "cjal" and args[0] == 1:
            index = len(calls)
            if index >= len(_CALLS) or args[1] != functions[_CALLS[index]] or pc + 4 not in sites:
                raise ValueError(f"unexpected kernel adapter call at {pc:#x}")
            calls.append({"call": pc, "function": _CALLS[index], "target": args[1], "return": pc + 4})
        elif pc not in (restore, dispatch) and (
                op in tal_copy_checker.INDIRECT_JUMP_OPS or op in {"mret", "ecall", "ebreak"}
                or any(dest not in sites for dest in tal_copy_checker._successors(pc, op, args))):
            raise ValueError(f"unexpected kernel adapter exit at {pc:#x}")
    if len(calls) != len(_CALLS):
        raise ValueError("missing kernel consumer call")
    return calls


def _body(body: bytes, start: int, functions: dict[str, int], counts: dict[str, int]) -> dict[str, Any]:
    """Charge the actual placed functions and check every direct edge and indirect return."""
    sites = encoding_sites.inspect_text(body, start, {})
    if len(set(functions.values())) != len(functions) or min(functions.values(), default=-1) != start:
        raise ValueError("kernel function addresses missing or aliased")
    ends = [*sorted(functions.values())[1:], start + len(body)]
    calls, returns = [], []
    for (name, first), end in zip(sorted(functions.items(), key=lambda row: row[1]), ends, strict=True):
        if first not in sites or end - first != 4 * counts[name]:
            raise ValueError(f"kernel function differs from step account at {name}")
        for pc in range(first, end, 4):
            op, args = sites[pc]
            if op == "ebreak" or op in tal_copy_checker.FORBIDDEN_CONTAINED_OPS:
                raise ValueError(f"unexpected {op} in compiled kernel at {pc:#x}")
            targets = tal_copy_checker._successors(pc, op, args)
            if op in tal_copy_checker.INDIRECT_JUMP_OPS:
                returns.append(pc)
            if op in tal_copy_checker.JUMP_OPS and args[0] == 1:
                target, continuation = targets
                if target not in functions.values():
                    raise ValueError(f"kernel call bypasses function entry at {pc:#x}")
                calls.append({"call": pc, "target": target, "return": continuation})
                targets = (continuation,)
            if any(not first <= target < end or target not in sites for target in targets):
                raise ValueError(f"kernel transfer escapes {name} at {pc:#x}")
    return {"address": start, "bytes": len(body), "sha256": digest_bytes(body),
            "functions": functions, "calls": calls, "returns": returns}


def export(root: Path, lifecycle: roster_target.Lifecycle, report: dict[str, Any]) -> dict[str, Any]:
    """Isolate the exact compiled stream and retain the timer, dispatch and source bindings."""
    text, _, data, _ = lifecycle.sections
    symbols = lifecycle.symbols
    if (text.addr != report["entries"]["kernel"] or text.name != ".text.kernel"
            or text.p_flags != 5 or data.name != ".data.kernel" or data.p_flags != 6 or any(data.data)):
        raise ValueError("invalid kernel entry, code or initializer")
    first = symbols["lifecycle_halt"] + 4
    stream = lifecycle.kernel_stream
    program = asm.Assembler(lifecycle_target.namespace(stream, "k_"), text_base=first)
    (code, extra), _, _ = program.assemble()
    body = bytes(code.data)
    padding = len(text.data) - (first - text.addr) - len(body)
    nop = dialect.encode("addi", [0, 0, 0], 0).to_bytes(4, "little")
    if (extra.data or code.addr != first or padding < 0
            or text.data[first - text.addr:] != body + nop * (padding // 4)):
        raise ValueError("isolated kernel body or executable alignment differs")
    counts = report["timer_account"]["function_instruction_counts"]
    functions = {name: program.symbols["k_" + name] for name in counts if "." not in name}
    if any(pc != symbols["k_" + name] for name, pc in functions.items()):
        raise ValueError("kernel function placement differs")
    compiled = _body(body, first, functions, counts)
    adapter = _adapter(text, first, functions, symbols)
    handlers = report["observations"]["lifecycle"]
    work = handlers["handler_steps_before_padding"]
    if (lifecycle.bound != report["timer_account"] or lifecycle_target.longest_path(counts) != lifecycle.bound
            or len(work) != len(handlers["release_instants"])
            or any(type(n) is not int or not 0 < n <= report["timer_account"]["longest_path_steps"] for n in work)):
        raise ValueError("kernel work differs from installed timer account")
    raw = composition.load(root)
    member, = (m for m in raw["members"] if m["id"] == "kernel")
    package = composition._package(root, member)
    unit = composition.reference(root, "components/supervisor/test/context_join.c")
    if package is None or any(report["inputs"][ref["path"]] != ref["sha256"]
                              for ref in [*package["sources"], unit]):
        raise ValueError("kernel or harness sources differ from capture")
    return {"entry": text.addr, "text_hex": text.data.hex(), "data_initializer_bytes": len(data.data),
            "descriptor_sources": package["sources"], "harness": unit, "stream_sha256": digest_bytes(stream.encode()),
            "compiled": compiled, "padding_bytes": padding, "adapter_calls": adapter,
            "timer_entry": symbols["lifecycle_timer_entry"], "supervisor_dispatch": symbols["vos_restore_dispatch"],
            "storage_dispatch": symbols["lifecycle_service_dispatch"] + 5 * 4, "timer_account": lifecycle.bound,
            "handler_steps_before_padding": work, "installed_grants": lifecycle.grants}
