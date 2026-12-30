# SPDX-License-Identifier: Apache-2.0
"""Controls for the structural service statement counter."""

from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_native_registers as registers
from vos import holdfast_native_service as service
from vos import holdfast_native_work as work


def _fixture() -> tuple[dict[str, registers.Term], dict[str, Any]]:
    terms = dict.fromkeys(service.FRAME_FUNCTIONS, registers.parse("IRFrame [SlotInt] IRNop"))
    budgets: dict[str, Any] = {name: {"statement_visit_bound": [2, 2]} for name in terms}
    terms["scan_step"] = registers.parse(
        "IRSeq (IRCall 2 [0%nat] 0) (IRSeq (IRCall 5 [0%nat] 1) IRNop)")
    terms["Submit"] = registers.parse(
        "IRFrame [SlotInt] (IRBranch (EVar 0) IRNop (IRLoop 4 (EVar 1) scan_step))")
    # Each original iteration costs ten including the loop test. Inlining and
    # dropping the trailing no-op and its join save four visits per iteration.
    budgets["Submit"]["statement_visit_bound"] = [43, 27]
    return terms, budgets


def _limits() -> None:
    terms, budgets = _fixture()
    work.verify(terms, budgets)
    for name, body in (
        ("Submit", "IRFrame [SlotInt] (IRBranch (EVar 0) IRNop (IRLoop 5 (EVar 1) scan_step))"),
        ("scan_step", "IRSeq (IRCall 2 [0%nat] 0) (IRSeq (IRCall 2 [0%nat] 1) IRNop)"),
        ("Submit", f"IRCall {service.FUNCTIONS.index('Submit')} [0%nat] 0"),
        ("Submit", f"IRCall {len(service.FUNCTIONS)} [0%nat] 0"),
    ):
        _refuse(terms | {name: registers.parse(body)}, budgets)
    for pair in ([43, 28], [42, 27], [43, 27.0]):
        changed = deepcopy(budgets)
        changed["Submit"]["statement_visit_bound"] = pair
        _refuse(terms, changed)
    del budgets["ViewValid"]
    _refuse(terms, budgets)


def _refuse(terms: dict[str, registers.Term], budgets: dict[str, Any]) -> None:
    try:
        work.verify(terms, budgets)
    except ValueError:
        return
    raise AssertionError("accepted changed service work")


def _masks() -> None:
    terms, budgets = _fixture()
    for op, mask, reg, reduced in (("BLt", 63, 1, True), ("BLe", 64, 1, True),
                                    ("BLt", 64, 1, False), ("BLt", 63, 0, False)):
        terms["Take"] = registers.parse(
            f"IRSeq (IRValAssign 1 (EBin BAnd (EVar 0) (EConst {mask}))) "
            f"(IRBranch (EBin {op} (EVar {reg}) (EConst 64)) (IRValAssign 2 (EVar 0)) (IRCall 2 [0%nat] 1))")
        budgets["Take"]["statement_visit_bound"] = [6, 3 if reduced else 6]
        work.verify(terms, budgets)
    ensure(work._visits(terms, optimized=True)["Take"] == 6, "guard tests a different register")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-work-loops-and-calls", _limits),
        Case("holdfast-native-work-branch-elimination", _masks),
    ]
