# SPDX-License-Identifier: Apache-2.0
"""Exercise the native [copy recovery cuts](../../docs/implementation/contracts/supervisor-context.md#copy-service-recovery-across-publication)."""

import shutil
import sys
import tempfile
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from tests.host_c import check_c17_controls
from vos import copy_service, toolenv

COPY = TOOLS.parent / "components/copy-service"
SUPERVISOR = TOOLS.parent / "components/supervisor"


def _mutants(harness: str) -> list[tuple[str, str, str]]:
    client = (COPY / "src/copy_client.c").read_text(encoding="utf-8")
    include = '#include "copy_client.c"'
    ensure(harness.count(include) == 1, "recovery fixture lost the client")
    source = harness.replace(include, client)
    controls = []
    for name, target, replacement, diagnostic in (
        ("old_reply", "key->generation == client->generation", "key->generation != 0",
         "!deliver(delayed, destination)"),
        ("wrong_session", "key->session == client->session", "key->session != 0",
         "!deliver(&wrong, destination)"),
        ("wrong_request", "key->request != client->request ||", "",
         "!deliver(&wrong, destination)"),
        ("double_result", "client->phase != VOS_COPY_LIVE ||", "client->phase == VOS_COPY_READY ||",
         "!deliver(reply, destination)"),
        ("lost_interruption", "VOS_COPY_PEER_RESTARTED : VOS_COPY_NO_RESULT;",
         "VOS_COPY_NO_RESULT : VOS_COPY_NO_RESULT;", "live ? VOS_COPY_PEER_RESTARTED"),
        ("truncated_generation", "next > UINT32_MAX ||", "", "UINT32_MAX + 1) == VOS_COPY_RETIRE_REFUSED"),
        ("early_open", "client->phase = VOS_COPY_RETIRED;", "client->phase = VOS_COPY_READY;",
         "vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 0, 0)"),
        ("armed", "produced || consumed || armed)", "produced || consumed || armed > 1)",
         "!vos_copy_client_reopen(&edge, SESSION, UINT32_MAX, 0, 0, 1)"),
        ("lost_request", "operation >= VOS_COPY_OPERATION_COUNT ||",
         "client->generation == VOS_COPY_GENERATION + 1 || operation >= VOS_COPY_OPERATION_COUNT ||",
         "vos_copy_client_publish(&client, &key, 0, sizeof fresh)"),
        ("lost_fresh", "destination[i] = bytes[i];",
         "destination[i] = client->generation == VOS_COPY_GENERATION ? bytes[i] : 0;",
         "!memcmp(destination, fresh"),
        ("extra_reset", "bitmap |= vos_kernel_lifecycle_mask(&lifecycle);",
         "bitmap |= vos_kernel_lifecycle_mask(&lifecycle); effects.unit[PEER].bytes[0] = 0;",
         "peer->bytes[0] == round"),
        ("late_peer", "case PEER: peer_visit(round, point);",
         "case PEER: if (point != CONTROL) now++; peer_visit(round, point);",
         "now == peer_releases[round]"),
    ):
        ensure(source.count(target) == 1, f"ambiguous copy recovery mutation {name}")
        controls.append((name, source.replace(target, replacement), diagnostic))
    return controls


def native_recovery() -> None:
    clang, gcc = shutil.which("clang"), shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("copy recovery needs both C compilers")
    work = toolenv.environment(TOOLS.parent, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="supervisor-copy-", dir=work) as directory:
        lane = Path(directory)
        (lane / "copy_service_config.h").write_text(
            copy_service.configuration_header(copy_service.configuration(TOOLS.parent)),
            encoding="utf-8", newline="\n")
        # Interrupt only after the service has executed the actual acceptance transition.
        service = (COPY / "src/copy_service.c").read_text(encoding="utf-8")
        accept = "(void)vos_copy_advance(&slot->life, VOS_COPY_ACCEPT);"
        ensure(service.count(accept) == 1, "ambiguous service acceptance cut")
        (lane / "observed_copy_service.c").write_text(
            service.replace(accept, accept + "\n    observe_accept(ring);"), encoding="utf-8", newline="\n")
        check_c17_controls(
            lane, clang, gcc, source=SUPERVISOR / "test/copy_recovery.c",
            include_dirs=(TOOLS.parent, TOOLS.parent / "kernel/include", SUPERVISOR / "include",
                          COPY / "include", COPY / "src", lane),
            supporting_sources=(SUPERVISOR / "src/supervisor.c", SUPERVISOR / "src/context.c",
                                SUPERVISOR / "test/copy_recovery_kernel.c"),
            binaries=("recovery_clang", "recovery_gcc"), success="supervisor copy recovery: ok",
            mutants=_mutants, minimum_mutants=12,
        )


def cases() -> list[Case]:
    return [Case("native supervisor, copy client and scheduled peer recovery", native_recovery, lane="guest")]
