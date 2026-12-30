#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Emit or compare the ring interface artifact from its declaration and register."""

import argparse
from pathlib import Path

from vos import corpus as corpus_mod
from vos.cli import Table, dispatch
from vos.dma_stream_binding import dma_stream_header
from vos.report import byte_difference
from vos.ring import ARTIFACT, DECLARATION, RingError, emit


def _emit(args: argparse.Namespace) -> int:
    root = corpus_mod.find_root()
    try:
        text = emit(root)
    except RingError as exc:
        print(f"FAIL: {exc}")
        return 1
    path = root / ARTIFACT
    path.write_text(text, encoding="utf-8", newline="")
    print(f"emitted {ARTIFACT} from {DECLARATION} and the register "
          f"({len(text.splitlines())} lines)")
    return 0


def _check(args: argparse.Namespace) -> int:
    root = corpus_mod.find_root()
    try:
        text = emit(root)
    except RingError as exc:
        print(f"FAIL: {exc}")
        return 1
    path = root / ARTIFACT
    if not path.is_file():
        print(f"FAIL: {ARTIFACT} is not in the working tree; `run.py ring emit` "
              f"writes it")
        return 1
    if (difference := byte_difference(text.encode("utf-8"), path.read_bytes())) is not None:
        _, line = difference
        print(f"FAIL: {ARTIFACT} is not what `run.py ring emit` writes; the first "
              f"difference is at line {line}")
        return 1
    print(f"ok: {ARTIFACT} is byte-identical to what `run.py ring emit` writes from "
          f"{DECLARATION} and the register")
    return 0


def _dma_header(args: argparse.Namespace) -> int:
    root = corpus_mod.find_root()
    try:
        text = dma_stream_header(root)
        args.path.write_text(text, encoding="utf-8", newline="")
    except (OSError, RingError) as exc:
        print(f"FAIL: {exc}")
        return 1
    print(f"emitted {args.path} from {DECLARATION}")
    return 0


TABLE: Table = {
    "emit": (_emit, "write the generated interface artifact from its owners"),
    "check": (_check, "re-emit and compare, byte for byte"),
    "dma-header": (_dma_header, "write the typed DMA stream pilot header"),
}


def _flags(command: str, parser: argparse.ArgumentParser) -> None:
    if command == "dma-header":
        parser.add_argument("path", type=Path, help="output path for the generated header")


def main(argv: list[str] | None = None) -> int:
    return dispatch(__doc__, TABLE, argv, flags=_flags, prog="run.py ring")
