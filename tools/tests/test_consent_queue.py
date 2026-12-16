# SPDX-License-Identifier: Apache-2.0
"""Native trusted consent queue controls."""

import shutil
import sys
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from tests.host_c import check_c17_baselines, check_replacement_mutants
from vos import toolenv

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "components/trusted-screen"
SOURCE = COMPONENT / "src/consent_queue.c"


def _native_controls() -> None:
    clang = shutil.which("clang")
    gcc = shutil.which("gcc")
    ensure(clang is not None and gcc is not None, "Clang and GCC are required in the Linux guest")
    if clang is None or gcc is None:
        return

    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="consent-queue-", dir=work) as td:
        scratch = Path(td)
        compile_args, support = check_c17_baselines(
            scratch, clang, gcc, source=SOURCE, include_dirs=(COMPONENT / "include",),
            supporting_sources=(COMPONENT / "test/test_consent_queue.c",),
            binaries=("test_consent_clang", "test_consent_gcc"), success="consent_queue: ok",
        )
        check_replacement_mutants(scratch, compile_args, support, SOURCE.read_text(encoding="utf-8"), (
            ("ignore_domain_capacity", "domain_pending >= domain_limit.pending",
             "domain_pending > domain_limit.pending"),
            ("ignore_domain_rate", "queue->attempts.domains[domain] >= domain_limit.attempts",
             "false"),
            ("refund_budget_on_restart", "    queue->generation = generation;",
             "    queue->attempts = (struct vos_consent_usage){0};\n    queue->generation = generation;"),
            ("ignore_handle_generation", "handle.generation != queue->generation || ", ""),
            ("replay_holder_action", "action_serial <= queue->last_review", "action_serial == 0"),
        ))


def cases() -> list[Case]:
    return [Case("consent_queue_native_controls", _native_controls, lane="guest")]
