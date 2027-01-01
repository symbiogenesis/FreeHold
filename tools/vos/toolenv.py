# SPDX-License-Identifier: Apache-2.0
"""Locked runtime and development environments for each checkout and OS."""

import hashlib
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from vos import env, pyversion

READY = "_VOS_TOOL_ENV"
PROJECT = "tools/pyproject.toml"
LOCK = "tools/uv.lock"


def checker_pins(root: Path) -> dict[str, str]:
    project = tomllib.loads((root / PROJECT).read_text(encoding="utf-8"))
    dependencies = project["dependency-groups"]["dev"]
    if not isinstance(dependencies, list):
        raise TypeError("dependency-groups.dev must be a list of exact development pins")
    pins: dict[str, str] = {}
    for dependency in dependencies:
        if not isinstance(dependency, str):
            raise TypeError("every development dependency must be an exact pin")
        name, separator, version = dependency.partition("==")
        if not separator or not version or "*" in version or name in pins:
            raise ValueError(f"invalid or duplicate development pin: {dependency}")
        pins[name] = version
    if set(pins) != {"ty", "ruff", "hypothesis"}:
        raise ValueError("dependency-groups.dev must pin ty, ruff and hypothesis")
    return {name: pins[name] for name in ("ty", "ruff")}


def guest_environment(root: Path, target: Path) -> Path:
    if (target.is_relative_to(root.resolve())
            # These are refused locations, never temporary-file destinations.
            or target.is_relative_to(Path("/tmp"))  # noqa: S108
            or target.is_relative_to(Path("/var/tmp"))  # noqa: S108
            or env.filesystem(target) in env.CROSS_OS_FILESYSTEMS | env.VOLATILE_FILESYSTEMS):
        raise ValueError(f"the guest Python environment needs persistent native storage: {target}")
    return target


def environment(root: Path, platform: str, *, development: bool = False) -> Path:
    name = f"venv-{platform}" + ("-dev" if development else "")
    if platform == "linux" and env.filesystem(root.resolve()) in env.CROSS_OS_FILESYSTEMS:
        return guest_environment(root, env.lane_root(env.lane_of(root)).resolve() / name)
    return root / "out" / name


def identity(root: Path, target: Path) -> str:
    digest = hashlib.sha256(str(target).encode("utf-8"))
    for name in (PROJECT, LOCK):
        digest.update((root / name).read_bytes())
    return digest.hexdigest()


def uv_environment(root: Path, target: Path) -> dict[str, str]:
    """Select one native environment without carrying another launcher's activation."""
    child = os.environ.copy()
    child.pop("VIRTUAL_ENV", None)
    child.pop(READY, None)
    child["UV_PROJECT_ENVIRONMENT"] = str(target)
    child["PYTHONUTF8"] = "1"
    if sys.platform == "linux" and not target.is_relative_to(root.resolve()):
        child.setdefault("PYTHONPYCACHEPREFIX", str(target.parent / "pycache"))
    return child


def bootstrap(root: Path, argv: list[str], *, development: bool = False) -> int | None:
    """Keep exact syncs disjoint. A settled development parent can serve runtime children."""
    try:
        pyversion.require_supported(root)
    except (OSError, ValueError) as err:
        print(str(err), file=sys.stderr)
        return 1
    try:
        target = environment(root, sys.platform, development=development)
        active = Path(sys.prefix)
        ready = os.environ.get(READY)
        if (not development and ready is not None and active != target
                and active == environment(root, sys.platform, development=True)
                and ready == identity(root, active)):
            return None
        token = identity(root, target)
    except (OSError, ValueError) as err:
        print(f"the tools require {PROJECT} and {LOCK}: {err}", file=sys.stderr)
        return 1
    if active == target and ready == token:
        return None
    uv = shutil.which("uv")
    if uv is None:
        print(f"uv is required; install the version in {PROJECT}'s "
              "tool.uv.required-version, then rerun this command", file=sys.stderr)
        return 1
    child_env = uv_environment(root, target)
    child_env[READY] = token
    groups = ["--group", "dev"] if development else ["--no-dev"]
    try:
        return subprocess.run(
            [uv, "run", "--project", str((root / PROJECT).parent), "--locked", "--exact",
             *groups, "--no-python-downloads", "python",
             str(root / "tools" / "run.py"), *argv],
            env=child_env, check=False).returncode
    except OSError as err:
        print(f"the tools environment could not be started: {err}", file=sys.stderr)
        return 1
