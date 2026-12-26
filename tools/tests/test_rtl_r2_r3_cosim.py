# SPDX-License-Identifier: Apache-2.0
"""Verilator 5.054 tests for extended v2 RVFI frames, mutants, and F-470 BMC oracles."""

import sys

from tests.harness import TOOLS, Case, ensure
from vos import rtl_r2_r3_cosim

_ROOT = TOOLS.parent


def _corpus_and_oracle() -> None:
    count = rtl_r2_r3_cosim.corpus_member_count(_ROOT)
    ensure(count >= 27, f"expected >=27 corpus members, got {count}")
    # Check tricky F-470 signed div/rem edge cases directly.
    ensure(rtl_r2_r3_cosim.oracle_m(0xFFFFFFFFFFFFFFFA, 3)[:2] == (0xFFFFFFFFFFFFFFFE, 0), "-6 / 3")
    ensure(rtl_r2_r3_cosim.oracle_m(0x8000000000000000, 0xFFFFFFFFFFFFFFFF)[:2]
           == (0x8000000000000000, 0), "INT64_MIN / -1")
    ensure(rtl_r2_r3_cosim.oracle_m(7, 0)[:2] == (0xFFFFFFFFFFFFFFFF, 7), "7 / 0")
    ensure(rtl_r2_r3_cosim.oracle_m(0xFFFFFFFFFFFFFFF9, 0x0000000100000000)[3]
           == 0xFFFFFFFFFFFFFFF9, "remw low word zero")
    ensure(rtl_r2_r3_cosim.oracle_bit(0xAA, 0)[2:] == (0, 0xAA), "czero on zero")
    ensure(rtl_r2_r3_cosim.oracle_bit(0xAA, 1)[2:] == (0xAA, 0), "czero on nonzero")


def _verilator_ext_and_bmc() -> None:
    if sys.platform == "win32":
        return
    ext = rtl_r2_r3_cosim.run_ext_frame_and_mutants(_ROOT)
    ensure(ext["passed"] is True and len(ext["killed_mutants"]) == 5,
           f"expected 5 killed ext frame mutants: {ext}")
    bmc = rtl_r2_r3_cosim.run_bmc_oracle_checks(_ROOT)
    ensure(bmc["passed"] is True and bmc["assertions"] >= 135, f"bmc oracle failed: {bmc}")


def cases() -> list[Case]:
    return [
        Case("rtl_r2_r3_corpus_and_oracle", _corpus_and_oracle),
        Case("rtl_r2_r3_verilator_ext_and_bmc", _verilator_ext_and_bmc),
    ]
