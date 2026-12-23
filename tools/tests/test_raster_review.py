# SPDX-License-Identifier: Apache-2.0
"""Exercise trusted presentation, input continuity and the real raster handoff."""

import shutil
import sys
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from tests.host_c import check_c17_controls
from vos import toolenv

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "components/trusted-screen"


def _mutants(code: str) -> list[tuple[str, str, str]]:
    delivery = "count == (deliver"
    pending = "!t.gate.service.pending"
    seeds = (
        ("blind", "if (gate->phase == VOS_WAIT_FRAME)", "if (false)", delivery),
        ("no_neutral", "gate->phase = VOS_WAIT_NEUTRAL;\n        return 0;",
         "gate->phase = VOS_QUIET; gate->since = event->tick;\n        return 0;", delivery),
        ("quiet", "gate->since >= policy->quiet", "gate->since >= 1", delivery),
        ("dwell", "gate->since >= policy->dwell", "gate->since >= 1", delivery),
        ("deadline", "event->tick >= gate->deadline", "event->tick > gate->deadline", delivery),
        ("slide", "|| !approve ||", "||", delivery),
        ("latch", "!event->latched ||", "", pending),
        ("loss", "!event->continuous ||", "", pending),
        ("sequence", "event->sequence != gate->sequence + 1", "false", pending),
        ("regression", "event->tick < gate->last_tick", "false", pending),
        ("pixels", "difference == 0", "difference < 255", pending),
        ("serial", "a->request.handle.serial == b->request.handle.serial", "true", pending),
        ("wrap", "policy->timeout > UINT64_MAX - now", "false", "!vos_review_begin"),
    )
    controls: list[tuple[str, str, str]] = []
    for name, before, after, diagnostic in seeds:
        ensure(code.count(before) == 1, f"missing or ambiguous review mutation {name}")
        controls.append((name, code.replace(before, after), diagnostic))
    return controls


def _native() -> None:
    clang = shutil.which("clang")
    gcc = shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("native raster review checks require Clang and GCC")
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="raster-review-", dir=work) as directory:
        check_c17_controls(
            Path(directory), clang, gcc, source=COMPONENT / "src/raster_review.c",
            include_dirs=(COMPONENT / "include",),
            supporting_sources=(COMPONENT / "src/consent_queue.c",
                                COMPONENT / "src/raster_export.c",
                                COMPONENT / "test/test_raster_review.c"),
            binaries=("review_clang", "review_gcc"), success="raster_review: ok",
            mutants=_mutants, minimum_mutants=13,
        )


def cases() -> list[Case]:
    return [Case("raster_review_presentation_and_input", _native, lane="guest")]
