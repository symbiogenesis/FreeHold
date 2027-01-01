#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""FreeHold build and validation tools.

    python tools/run.py                      run the default host gates
    python tools/run.py --fix                also repair derived artifacts, then validate
    python tools/run.py --check --tests      include the tools' behavioral tests
    python tools/run.py check                one gate alone, after a document edit
    python tools/run.py coread --show R-15-073c
    python tools/run.py model build          dispatched into WSL from here
    python tools/run.py evidence             the whole exit-evidence sweep

The [command table](vos/commands.py#COMMANDS) lists commands, execution lanes
and host exceptions. On Windows, guest commands run in WSL unless the first
argument selects a host-compatible subcommand or help flag.
With no command name, [gate](vos/cli/gate.py#main) receives all flags.

Arguments after the command name are passed verbatim to that command's `main(argv)`.
Exit 0 is clean and 1 is a finding. The repository root is resolved from this file's
path rather than the working directory.
"""

import io
import os
import shlex
import subprocess
import sys
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from typing import cast

# Put `tools/` on `sys.path` so `vos` can be imported without package installation.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vos import pyversion

if __name__ == "__main__":
    try:
        pyversion.require_supported(Path(__file__).resolve().parents[1])
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error

from vos import corpus as corpus_mod
from vos import toolenv
from vos.commands import BY_NAME, COMMANDS, Command

type CommandMain = Callable[[list[str]], int]

# WSL invocation prefix. Uses the toolchain's default distribution; see
# [the host selection guidance](README.md#running-them). `-B` keeps the outer
# pre-bootstrap interpreter from writing `.pyc` files back across `/mnt/`.
WSL_COMMAND_PREFIX = ("wsl", "-u", "root", "-e", "python3", "-B", "tools/run.py")


def _utf8_output() -> None:
    """Reconfigure stdout and stderr to UTF-8 when backed by `io.TextIOWrapper`."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")


def _usage() -> str:
    """Format the command table and lane annotations for `--help`."""
    width = max(len(command.name) for command in COMMANDS)
    lines = [__doc__.split("\n\n")[0], "", "usage: run.py [command] [options]", "", "commands:"]
    for command in COMMANDS:
        lane = "" if command.lane == "host" else "  [wsl]"
        lines.append(f"  {command.name:<{width}}  {command.summary}{lane}")
    lines += ["",
              "Run `run.py <command> --help` for options. The default command is gate.",
              "On Windows, [wsl] commands run in WSL by default."]
    return "\n".join(lines)


def _run_in_wsl(root: Path, command: Command, argv: list[str]) -> int:
    """Re-launch a guest command through WSL from the repository root."""
    print(f"== {command.name} runs in WSL; re-launching there", file=sys.stderr, flush=True)
    try:
        return subprocess.run([*WSL_COMMAND_PREFIX, command.name, *argv],
                              cwd=root, check=False).returncode
    except OSError as err:
        retry = shlex.join(["python3", "tools/run.py", command.name, *argv])
        print(f"the guest lane could not be reached: {err}\n"
              f"run it inside WSL as: {retry}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    _utf8_output()
    args = list(sys.argv[1:] if argv is None else argv)

    if args and args[0] in ("help", "--help", "-h"):
        print(_usage())
        return 0

    # With no command name (or only flags), dispatch to `gate`.
    if not args or args[0].startswith("-"):
        command_name, command_args = "gate", args
    else:
        command_name, command_args = args[0], args[1:]

    command = BY_NAME.get(command_name)
    if command is None:
        print(f"no such command: {command_name}\n\n{_usage()}", file=sys.stderr)
        return 2

    root = corpus_mod.find_root()
    guest = command.guest_only(command_args) and sys.platform == "win32"
    # Keep recovery available when uv cannot start. Check the lock before merging
    # in complete and before running repair and validation in finish.
    # Model preparation runs its own locked, model-only environment after path selection.
    standalone = (command_name == "worktree" or args[:2] == ["prepare", "model"]
                  or (command_name == "fanout"
                      and (not command_args or command_args[0] in {"init", "integrate", "status", "--help", "-h"})))
    if not guest and not standalone:
        development = (command_name in {"fanout", "prepare", "provision", "test", "typecheck"}
                       or (command_name == "gate" and "--docs" not in command_args))
        if (status := toolenv.bootstrap(root, args, development=development)) is not None:
            return status

    # Test workers and static analysis read CheriAsm directly. Prepare the
    # shared cache on Windows when a guest run needs a host path or offline mode.
    host_override = os.environ.get("CHERIASM_OFFLINE") == "1" or bool(os.environ.get("CHERIASM_REPO"))
    if command_name in {"test", "typecheck"} or (guest and host_override and not standalone):
        from vos import cheriasm_pin

        try:
            cheriasm_pin.prepare(root / "tools")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Cannot prepare CheriAsm: {error}", file=sys.stderr)
            return 1

    if guest:
        return _run_in_wsl(root, command, command_args)

    if command_name in {"memory-planner", "memory-certificates", "memory-candidates", "test"}:
        from vos import arenaplan_pin

        try:
            arenaplan_pin.activate()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Cannot prepare ArenaPlan: {error}\n"
                  "For offline setup use arenaplan-pin prepare --repo PATH.", file=sys.stderr)
            return 1

    if command_name in {"worktree", "fanout", "compiler-build", "test", "typecheck"}:
        import gitfanout_bootstrap

        try:
            gitfanout_bootstrap.activate(offline=command_name == "fanout")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Cannot prepare GitFanout: {error}\n"
                  "Run worktree list to populate the cache or point GITFANOUT_REPO at a local clone.",
                  file=sys.stderr)
            return 1

    module = import_module(command.module)
    return cast("CommandMain", module.main)(command_args)


if __name__ == "__main__":
    sys.exit(main())
