# SPDX-License-Identifier: Apache-2.0
"""Recount copy-service statement visits on the two sides of the Stage 0 passes."""

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from vos import holdfast_native_resources, holdfast_native_service

if TYPE_CHECKING:
    from vos.holdfast_native_registers import Term


def _masked_guard(assignment: Term, following: Term) -> bool:
    """The preceding mask must imply the immediately following unsigned comparison."""
    match assignment, following:
        case (("IRValAssign", (reg, ("EBin", ("BAnd", _, ("EConst", (str(mask),)))))),
              ("IRBranch", (("EBin", (op, ("EVar", (tested,)), ("EConst", (str(limit),)))), _, _))):
            return reg == tested and (op == "BLt" and int(mask) < int(limit)
                                      or op == "BLe" and int(mask) <= int(limit))
        case _:
            return False


def _visits(terms: Mapping[str, Term], *, optimized: bool) -> dict[str, int]:
    """Evaluate the structural limit on the frozen dispatch graph, charging every occurrence."""
    active: set[str] = set()
    counts: dict[str, int] = {}

    def function(name: str) -> int:
        if name in active or name not in terms:
            raise ValueError(f"recursive or missing service definition {name}")
        if name not in counts:
            active.add(name)
            counts[name] = visit(terms[name])
            active.remove(name)
        return counts[name]

    def visit(node: str | Term) -> int:
        if isinstance(node, str):
            raise ValueError("expected a service statement")
        op, args = node
        if op in ("IRRead", "IRWrite", "IRValAssign", "IRFailExit", "IRNop"):
            return 1
        if op in ("scan_step", "copy_prefix"):
            return function(op)
        if op == "IRFrame":
            return 1 + visit(args[1])
        if op == "IRLoop" and isinstance(args[0], str):
            return 1 + int(args[0]) * (1 + visit(args[2]))
        if op == "IRCall" and isinstance(args[0], str):
            index = int(args[0])
            if not 0 <= index < len(holdfast_native_service.FUNCTIONS):
                raise ValueError("unknown service call target")
            callee = holdfast_native_service.FUNCTIONS[index]
            if optimized and callee in holdfast_native_resources._INLINED:
                return 1  # The call becomes one value assignment in the caller.
            return 1 + function(callee)
        if op == "IRBranch":
            return 1 + max(visit(args[1]), visit(args[2]))
        if op == "IRSeq":
            left, right = args
            if optimized and isinstance(left, tuple) and isinstance(right, tuple):
                if left[0] == "IRNop":
                    return visit(right)
                if right[0] == "IRNop":
                    return visit(left)
                if _masked_guard(left, right):
                    right = right[1][1]
            return 1 + visit(left) + visit(right)
        raise ValueError(f"unsupported service work term {op}")

    return {name: function(name) for name in holdfast_native_service.FRAME_FUNCTIONS}


def verify(terms: Mapping[str, Term], budgets: Mapping[str, Any]) -> None:
    """Compare each function and both visit bounds, including helpers outside the call table."""
    original = _visits(terms, optimized=False)
    optimized = _visits(terms, optimized=True)
    if budgets.keys() != original.keys():
        raise ValueError("service work function inventory differs")
    for name, count in original.items():
        record = budgets[name]
        reported = record.get("statement_visit_bound") if isinstance(record, dict) else None
        if (not isinstance(reported, list) or any(type(value) is not int for value in reported)
                or reported != [count, optimized[name]]):
            raise ValueError(f"service statement visit bound differs for {name}")
