# SPDX-License-Identifier: Apache-2.0
"""Exercise the protected call observations beneath the retained file hashes."""

import gzip
import tempfile
from dataclasses import replace
from functools import partial
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_copy_replay import _CONTEXT, _fixture
from vos import copy_replay, copy_switch, copy_switch_trace

_EVIDENCE = TOOLS.parent / "docs/implementation/retained-evidence/m71a-protected-copy-20261223"


def _transfers() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    with tempfile.TemporaryDirectory(prefix="protected-copy-") as directory:
        root = Path(directory).resolve()
        case = copy_replay._compose(root, _fixture(root), selected, _CONTEXT, "lower", None, switched=True)
        code, data, client, service = case.loads.segments
        lines = gzip.decompress((_EVIDENCE / "lower.log.gz").read_bytes()).decode().splitlines()
        check = partial(copy_replay._observe, selected, case)
        row = check(lines)["observed"]
        ensure(row["client_returns"] == 3 and len(row["calls"]) == 3, "three protected transfers")
        kernel, _ = copy_switch.programs(code.address, selected.offsets, selected.body, selected.generation, None)
        bad = replace(client, data=client.data[:-4] + bytes(4))
        changed = replace(case, loads=replace(case.loads, segments=(code, data, bad, service)))
        _refused(partial(copy_replay._observe, selected, changed, lines), "loads differ")

        def at(name: str) -> int:
            return next(i for i, line in enumerate(lines)
                        if line.startswith("I ") and int(line.split()[2], 16) == kernel.symbols[name][1])

        for symbol, change, message in (
                ("edge_0", "X 6 0 0000000000000063", "edge selector"),
                ("call_1", "X 1 0 0000000000000000", "switcher link"),
                ("return_2", "X 31 0 0000000000000000", "frame recovery")):
            index = at(symbol) + 1
            _refused(partial(check, [*lines[:index], change, *lines[index + 1:]]), message)
        # Try to install a service export directly in client memory, then omit a clear.
        imported = row["client_stack"]["base"] + 56
        index = next(i for i, line in enumerate(lines) if line.startswith(f"W {imported:016X} 8 1 "))
        direct = f"W {imported:016X} 8 1 {row['calls'][0]['sentry']['packed']:016X}"
        _refused(partial(check, [*lines[:index], direct, *lines[index + 1:]]), "switcher write")
        index = at("cleanup_1") + 1
        _refused(partial(check, [*lines[:index], *lines[index + 1:]]), "switcher write")
        _refused(partial(check, lines[:at("restore_2")]), "incomplete switcher")


def _premature_read() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    with tempfile.TemporaryDirectory(prefix="protected-copy-phase-") as directory:
        root = Path(directory).resolve()
        case = copy_replay._compose(root, _fixture(root), selected, _CONTEXT, "lower", "phase", switched=True)
        lines = gzip.decompress((_EVIDENCE / "lower-phase.log.gz").read_bytes()).decode().splitlines()
        check = partial(copy_switch_trace.observe, case.loads, selected.offsets, selected.body, selected.config)
        row = check(lines, "phase")
        ensure(row["client_returns"] == 1 and len(row["calls"]) == 2, "phase fault restored a caller")
        frame = row["protected_state"]["base"] + 256
        slot = next(line for line in lines if line.startswith(f"R {frame:016X} 8 1 "))
        phase = max(i for i, line in enumerate(lines) if line.startswith(f"R {frame + 48:016X} 8 0 "))
        _refused(partial(check, [*lines[:phase], slot, *lines[phase:]], "phase"), "saved caller field")


def _grant_reads() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    with tempfile.TemporaryDirectory(prefix="protected-grants-") as directory:
        root = Path(directory).resolve()
        destination = _fixture(root)
        for placement in ("lower", "upper"):
            case = copy_replay._compose(root, destination, selected, _CONTEXT, placement, None, switched=True)
            lines = gzip.decompress((_EVIDENCE / f"{placement}.log.gz").read_bytes()).decode().splitlines()
            check = partial(copy_replay._observe, selected, case)
            observed = check(lines)["observed"]
            private = observed["protected_state"]["base"]
            client = observed["client_stack"]["base"]
            # The first depth guard and edge selector both read zero. A RAM
            # replay alone cannot distinguish the two locations.
            guard = lines.index(f"R {private:016X} 8 0 0000000000000000")
            other = f"R {private + 16:016X} 8 0 0000000000000000"
            _refused(partial(check, [*lines[:guard], other, *lines[guard + 1:]]), "read differs")
            _refused(partial(check, [*lines[:guard], *lines[guard + 1:]]), "read differs")
            _refused(partial(check, [*lines[:guard - 1], *lines[guard + 2:]]), "continuation")
            _refused(partial(check, [*lines[:guard + 1], "X 7 0 0000000000000001", *lines[guard + 2:]]),
                     "load differs")
            first = next(i for i, line in enumerate(lines) if line.startswith(f"R {client:016X} "))
            _refused(partial(check, [*lines[:first + 1], lines[first + 1].replace("X 10 1", "X 10 0"),
                                     *lines[first + 2:]]), "load differs")
            # An extra read after a scalar literal has no authorizing load.
            _refused(partial(check, [*lines[:first + 4], lines[first], *lines[first + 4:]]),
                     "unexpected switcher memory")


def cases() -> list[Case]:
    return [Case("copy-switch-exact-authority-and-cleanup", _transfers),
            Case("copy-switch-both-layouts-bind-loads-and-control-flow", _grant_reads),
            Case("copy-switch-refuse-before-restore", _premature_read)]
