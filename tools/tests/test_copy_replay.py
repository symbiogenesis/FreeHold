# SPDX-License-Identifier: Apache-2.0
"""Check translation and trace identity against the retained private copy caller."""

import gzip
import tempfile
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import composition_copy_handoff as handoff
from vos import copy_activation, copy_replay, fixed_boot

_CONTEXT = dict.fromkeys(("target", "specification", "model", "descriptor", "profile", "decoder", "dictionary"),
                         "0" * 64)


def _fixture(root: Path) -> Path:
    profile = root / handoff._CONFIG
    profile.parent.mkdir(parents=True)
    profile.write_bytes((TOOLS.parent / handoff._CONFIG).read_bytes())
    destination = root / "out/copy"
    destination.mkdir(parents=True)
    return destination


def _placement() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    with tempfile.TemporaryDirectory(prefix="copy-placement-") as directory:
        root = Path(directory).resolve()
        compose = partial(copy_replay._compose, root, _fixture(root), selected, _CONTEXT)
        identities: set[str] = set()
        for fault in (None, *copy_activation.CALLS):
            low, high = (compose(name, fault) for name in ("lower", "upper"))
            member = low.binding["packages"][1]["artifact"]
            ensure(member == high.binding["packages"][1]["artifact"] and member not in identities,
                   "only changing service bytes should change the fixture member across layouts")
            identities.add(member)
            for case in (low, high):
                ensure(case.binding["image"]["sha256"] == selected.cases[case.name]["image_sha256"],
                       "whole reconstructed image must match")
                ensure(fixed_boot.load_recipe(root, case.recipe).expected is None, "fresh observation")
            if fault is None or fault == copy_activation.CALLS[0]:
                name = "success" if fault is None else "aborted"
                path = (TOOLS.parent / handoff._CLEANUP).with_name(f"{name}.log.gz")
                lines = gzip.decompress(path.read_bytes()).decode().splitlines()
                result = copy_replay._observe(selected, low, lines)
                ensure(result["memory"]["tagged_reads"] > 0, "expected tagged frame and stack traffic")
                _refused(partial(copy_replay._observe, selected, low, lines[:-20]), "isolated copy")


def _drift() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    with tempfile.TemporaryDirectory(prefix="copy-drift-") as directory:
        root = Path(directory).resolve()
        compose = partial(copy_replay._compose, root, _fixture(root))
        altered = replace(selected, offsets={**selected.offsets, "vos_copy_notify": 0})
        _refused(partial(compose, altered, _CONTEXT, "lower", None), "exported addresses")
        with patch.object(copy_activation, "fault_control", return_value=selected.body):
            _refused(partial(compose, selected, _CONTEXT, "lower", copy_activation.CALLS[0]),
                     "composed image differs")
        case = compose(selected, _CONTEXT, "upper", None)
        with patch.object(fixed_boot, "run", return_value={"timed_out": True, "findings": ["timeout"]}):
            _refused(partial(copy_replay._execute, root, root, root, selected, case, "0" * 64),
                     "boot binding or verdict")
        ensure(not (root / case.recipe).with_name("replay.log.gz").exists(), "timeout published a replay")
        _refused(partial(copy_replay.run, root, root, Path("relative"), "out/other"), "absolute focused")


def cases() -> list[Case]:
    return [Case("copy-replay-fixed-translation-and-traces", _placement),
            Case("copy-replay-wiring-fault-and-process-drift", _drift)]
