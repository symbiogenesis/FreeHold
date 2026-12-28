# SPDX-License-Identifier: Apache-2.0
"""Local GitFanout CLI. Commands run only when provided by the current caller."""

import argparse
import subprocess
import sys
from pathlib import Path
from typing import override

from . import worktree
from .manager import Batch, Manager


class LocalBatch(Batch):
    check: list[str]


class Local(Manager[LocalBatch]):
    def __init__(self, check: list[str]) -> None:
        self.check = check

    @override
    def options(self, root: Path, args: argparse.Namespace) -> dict[str, object]:
        return {"check": self.check}

    @override
    def validate_options(self, state: LocalBatch) -> None:
        check = state.get("check")
        if not isinstance(check, list) or not all(isinstance(arg, str) for arg in check):
            raise ValueError("invalid check in batch")

    @override
    def settle(self, root: Path, state: LocalBatch, path: Path, args: argparse.Namespace) -> str:
        if self.check != state["check"]:
            raise ValueError("repeat the original --check command when resuming")
        return super().settle(root, state, path, args)

    @override
    def validate(self, root: Path, state: LocalBatch) -> None:
        if self.check:
            subprocess.run(self.check, cwd=root, check=True)
        else:
            print("No project check requested. Verifying Git state only.")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["worktree"]:
        return worktree.main(args[1:])
    check: list[str] = []
    if "--check" in args:
        marker = args.index("--check")
        check, args = args[marker + 1:], args[:marker]
        if not check or args[:1] not in (["init"], ["complete"], ["finish"]):
            print("use --check COMMAND [ARG ...] last with init, complete or finish", file=sys.stderr)
            return 2
    if not args or args[0] in {"-h", "--help"}:
        print("Use gitfanout worktree --help to list, create or verify workers.\n"
              "Append --check COMMAND [ARG ...] to init, complete or finish for local validation.")
    return Local(check).main(args, find_root=worktree.find_root)


if __name__ == "__main__":
    raise SystemExit(main())
