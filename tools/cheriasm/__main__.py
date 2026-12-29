# SPDX-License-Identifier: Apache-2.0
"""Assemble one CHERI-RISC-V source unit into a fixed-address ELF64 image."""

import argparse
from collections.abc import Sequence
from pathlib import Path

from .asm import assemble_file
from .dialect import AsmError, load


class _Args(argparse.Namespace):
    source: Path
    table: Path
    output: Path
    section_limit: int


def main(argv: Sequence[str] | None = None) -> None:
    """Parse one assembly request and report invalid inputs as command-line errors."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", type=Path, help="UTF-8 assembly file")
    parser.add_argument(
        "--table", type=Path, required=True, help="generated dialect table (version 1)"
    )
    parser.add_argument("-o", "--output", type=Path, required=True, help="output ELF file")
    parser.add_argument(
        "--section-limit",
        type=int,
        default=16 * 1024 * 1024,
        help="maximum bytes per section (default 16777216)",
    )
    args = parser.parse_args(argv, namespace=_Args())
    if args.section_limit <= 0:
        parser.error("section limit must be positive")
    try:
        if args.output.exists() and any(args.output.samefile(p) for p in (args.source, args.table)):
            parser.error("output must differ from the source and table")
        assemble_file(
            args.source, args.output, isa=load(args.table), section_limit=args.section_limit
        )
    except (OSError, ValueError, AsmError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
