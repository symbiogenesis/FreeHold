# SPDX-License-Identifier: Apache-2.0
"""Recount projected statement visits and transfer instructions on every Stage 0 route."""

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from vos import holdfast_native_resources, holdfast_native_service

if TYPE_CHECKING:
    from vos.holdfast_native_registers import Term


def _masked_guard(assignment: Term, following: Term) -> bool:
    """The preceding mask must imply the immediately following unsigned comparison."""
    match assignment, following:
        case (("IRValAssign", (reg, ("EBin", ("BAnd", _, ("EConst", (str(mask),)))))),
              ("IRBranch", (("EBin", (op, ("EVar", (tested,)), ("EConst", (str(limit),)))), _, _))):
            return reg == tested and (
                (op == "BLt" and int(mask) < int(limit)) or (op == "BLe" and int(mask) <= int(limit))
            )
        case _:
            return False


def _limits(
    terms: Mapping[str, Term], functions: tuple[str, ...], *, optimized: bool,
    capacity: int = 0, spans: Mapping[str, int] | None = None, control: Literal["calls", "depth"] | None = None,
) -> dict[str, int]:
    """Evaluate one metric at a time so different branches can maximize visits and transfers."""
    dispatch = ("ComputePacketChecksum", "CopyPacketToDst") if capacity else holdfast_native_service.FUNCTIONS
    step = int(spans is None and control is None)
    active: set[str] = set()
    counts: dict[str, int] = {}

    def function(name: str) -> int:
        if name in active or name not in terms or name not in functions:
            raise ValueError(f"recursive or missing native definition {name}")
        if name not in counts:
            active.add(name)
            counts[name] = visit(terms[name], name)
            active.remove(name)
        return counts[name]

    def visit(node: str | Term, caller: str) -> int:
        match node:
            case str():
                raise ValueError(f"expected a projected statement, got atom {node!r}")
            case _:
                op, args = node
        if op in ("IRRead", "IRWrite", "IRValAssign", "IRFailExit", "IRNop", "IRCap", "IRSpillCap"):
            return step
        if op in ("scan_step", "copy_prefix"):
            # Helpers are expanded in place. Their calls save the enclosing frame's registers.
            if op in active or op not in terms:
                raise ValueError(f"recursive or missing projected helper {op}")
            active.add(op)
            result = visit(terms[op], caller)
            active.remove(op)
            return result
        if op == "width_case" and capacity and isinstance(args[1], tuple) and args[1][0] == "fun":
            # Width four reaches all five branches and the largest prefix loop.
            return 5 * step + max(step, visit(args[1][1][2], caller))
        if op == "IRFrame":
            return step + visit(args[1], caller)
        if op == "IRLoop" and isinstance(args[0], str):
            count = {"n": 4, "capacity": capacity}.get(args[0]) if capacity else None
            if count is None:
                count = int(args[0])
            body = visit(args[2], caller)
            if control == "depth":
                return body
            limit = step + count * (step + body)
            # The two fixed packet loops expand to n iterations and n-1 joins.
            if optimized and capacity and 0 < count <= 8 and args[1] == ("EConst", ("1",)):
                limit -= 2 * step
            return limit
        if op == "IRCall" and isinstance(args[0], str):
            index = int(args[0])
            if not 0 <= index < len(dispatch):
                raise ValueError("unknown projected call target")
            callee = dispatch[index]
            if optimized and callee in holdfast_native_resources._INLINED:
                return step
            child = function(callee)
            if spans is None:
                return 1 + child
            return holdfast_native_resources.transfer_words(spans[caller], spans[callee]) + child
        if op == "IRBranch":
            return step + max(visit(args[1], caller), visit(args[2], caller))
        if op == "IRSeq":
            left, right = args
            if optimized and isinstance(left, tuple) and isinstance(right, tuple):
                if left[0] == "IRNop":
                    return visit(right, caller)
                if right[0] == "IRNop":
                    return visit(left, caller)
                if _masked_guard(left, right):
                    right = right[1][1]
            if control == "depth":
                return max(visit(left, caller), visit(right, caller))
            return step + visit(left, caller) + visit(right, caller)
        raise ValueError(f"unsupported native work term {op}")

    return {name: function(name) for name in functions}


def _visits(terms: Mapping[str, Term], *, optimized: bool) -> dict[str, int]:
    return _limits(terms, holdfast_native_service.FRAME_FUNCTIONS, optimized=optimized)


def _check_pair(value: object, expected: list[int], label: str) -> None:
    if not isinstance(value, list) or any(type(n) is not int for n in value) or value != expected:
        raise ValueError(f"{label} differs from projected work")


def verify(terms: Mapping[str, Term], budgets: Mapping[str, Any]) -> None:
    """Compare each service function and both visit bounds."""
    original = _visits(terms, optimized=False)
    optimized = _visits(terms, optimized=True)
    if budgets.keys() != original.keys():
        raise ValueError("service work function inventory differs")
    for name, count in original.items():
        record = budgets[name]
        reported = record.get("statement_visit_bound") if isinstance(record, dict) else None
        _check_pair(reported, [count, optimized[name]], f"service statement visit bound for {name}")


def _verify_linked(
    terms: Mapping[str, Term], registers: Mapping[str, Any], capacity: int,
) -> None:
    """Serial calls reuse the control frame and pay each transfer separately."""
    functions = tuple(registers)
    calls = _limits(terms, functions, optimized=True, capacity=capacity, control="calls")
    depth = _limits(terms, functions, optimized=True, capacity=capacity, control="depth")
    for name, row in registers.items():
        linked = row.get("linked_calls")
        if (not isinstance(linked, dict) or type(row.get("call_count_bound")) is not int
                or type(linked.get("depth_bound")) is not int
                or row["call_count_bound"] != calls[name] or linked["depth_bound"] != depth[name]):
            raise ValueError(f"{name} linked call count or depth differs from the projection")
        _check_pair(linked.get("word_bound"), [n + 11 * calls[name] for n in row["call_word_bound"]],
                    f"{name} linked transfer words")
        _check_pair(linked.get("private_byte_bound"), [n + 16 * depth[name] for n in row["peak_private_bytes"]],
                    f"{name} linked private storage")


def verify_routes(
    terms: Mapping[str, Term], registers: Mapping[str, Any], budgets: Mapping[str, Any], *, client: str,
    linked: bool = False,
) -> None:
    """Recount both assignments before and after optimization, then check linked control costs."""
    capacities = (3, 9) if client == "first_slice" else (0,)
    functions = tuple(registers)
    if client not in ("first_slice", "copy_service") or budgets.keys() != {str(c) for c in capacities}:
        raise ValueError("native work capacity inventory mismatch")
    for capacity in capacities:
        table = budgets[str(capacity)]
        if not isinstance(table, dict) or table.keys() != registers.keys():
            raise ValueError("native work function inventory differs")
        visits = [_limits(terms, functions, optimized=opt, capacity=capacity) for opt in (False, True)]
        for name, row in table.items():
            pair = row.get("statement_visit_bound") if isinstance(row, dict) else None
            _check_pair(pair, [v[name] for v in visits], f"{name} statement visit bound at capacity {capacity}")
        for optimized in (False, True):
            words = [
                _limits(terms, functions, optimized=optimized, capacity=capacity,
                        spans={name: row["register_span"][i] for name, row in registers.items()})
                for i in (0, 1)
            ]
            for name, row in registers.items():
                stage = row if optimized else row.get("before_optimization")
                pair = stage.get("call_word_bound") if isinstance(stage, dict) else None
                _check_pair(pair, [w[name] for w in words], f"{name} call word bound (optimized={optimized})")
        if linked:
            _verify_linked(terms, registers, capacity)
