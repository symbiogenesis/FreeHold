# SPDX-License-Identifier: Apache-2.0
"""Build the verified ArenaPlan snapshot for the running Python ABI."""

import importlib
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

from filelock import FileLock

from vos.receipts import digest

_SUFFIX = str(sysconfig.get_config_var("EXT_SUFFIX"))
_MODULE = "arenaplan" + _SUFFIX
_BUILDER = "tools/vos/arenaplan_native.py"


def _cmake() -> list[str]:
    """Find CMake on PATH or in a matching Visual Studio C++ installation."""
    cmake = shutil.which("cmake")
    if sys.platform != "win32":
        if cmake is None:
            raise ValueError("building ArenaPlan requires CMake 3.18 or later")
        return [cmake]
    arm = sysconfig.get_platform() == "win-arm64"
    if cmake is None and (programs := os.environ.get("PROGRAMFILES(X86)", "")):
        vswhere = Path(programs) / "Microsoft Visual Studio/Installer/vswhere.exe"
        if vswhere.is_file():
            result = subprocess.run(
                [str(vswhere), "-latest", "-products", "*", "-requires",
                 "Microsoft.VisualStudio.Component.VC.CMake.Project",
                 "Microsoft.VisualStudio.Component.VC.Tools." + ("ARM64" if arm else "x86.x64"),
                 "-find", r"Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe", "-utf8"],
                capture_output=True, encoding="utf-8", check=True, timeout=30)
            cmake = result.stdout.strip() or None
    if cmake is None:
        raise ValueError("building ArenaPlan requires CMake and the Visual Studio C++ build tools")
    if os.environ.get("CMAKE_GENERATOR", "Visual Studio").startswith("Visual Studio"):
        return [cmake, "-A", "ARM64" if arm else "x64"]
    return [cmake]


def _build(source: Path, stage: Path) -> None:
    """Use upstream's CMake generation checks and install only the extension."""
    cmake, *options = _cmake()
    with tempfile.TemporaryDirectory(prefix="arenaplan-") as build:
        for args in (
            ["-S", str(source), "-B", build, "-DSKBUILD=ON", "-DCMAKE_BUILD_TYPE=Release",
             f"-DPython_EXECUTABLE={sys.executable}", *options],
            ["--build", build, "--config", "Release"],
            ["--install", build, "--config", "Release", "--prefix", str(stage)],
        ):
            result = subprocess.run([cmake, *args], cwd=build, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, check=False, timeout=180)
            if result.returncode:
                details = result.stdout.decode(errors="replace")[-3000:]
                raise ValueError(f"ArenaPlan CMake {args[0]} failed: {details}")


def _directory(root: Path, source: Path) -> Path:
    # Windows and WSL can use the same source checkout.
    abi = _SUFFIX.removeprefix(".").rsplit(".", 1)[0]
    directory = root / "out/arenaplan-native" / source.name / f"{abi}-{digest(root / _BUILDER)[:12]}"
    if directory.resolve() != directory:
        raise ValueError(f"redirected ArenaPlan build: {directory}")
    return directory


def _receipt(root: Path, source: Path, module: Path) -> bytes:
    return f"{source.name}\n{digest(root / _BUILDER)}\n{module.name}\n{digest(module)}\n".encode()


def _verify(root: Path, source: Path, directory: Path) -> Path:
    module = directory / _MODULE
    receipt = directory / "build.sha256"
    if (not directory.is_dir() or set(directory.iterdir()) != {module, receipt}
            or any(path.is_symlink() or not path.is_file() for path in (module, receipt))
            or receipt.read_bytes() != _receipt(root, source, module)):
        raise ValueError(f"invalid ArenaPlan build: {directory}")
    return module


def _prepare(root: Path, source: Path) -> Path:
    directory = _directory(root, source)
    if not directory.exists():
        directory.parent.mkdir(parents=True, exist_ok=True)
        lock = directory.with_name(f"{directory.name}.lock")
        if lock.resolve() != lock:
            raise ValueError(f"redirected ArenaPlan build lock: {lock}")
        with FileLock(lock, timeout=300, fallback_to_soft=False, preserve_lock_file=True):
            if not directory.exists():
                with tempfile.TemporaryDirectory(dir=directory.parent) as scratch:
                    stage = Path(scratch) / "install"
                    _build(source, stage)
                    (stage / "build.sha256").write_bytes(_receipt(root, source, stage / _MODULE))
                    _verify(root, source, stage)
                    stage.rename(directory)
    return _verify(root, source, directory)


def activate(root: Path, source: Path) -> None:
    """Expose the local build to this command and its multiprocessing workers."""
    module = _prepare(root, source)
    if not sys.path or sys.path[0] != str(module.parent):
        sys.path.insert(0, str(module.parent))
    try:
        loaded = importlib.import_module("arenaplan")
    except ImportError as error:
        raise ValueError(f"could not load ArenaPlan extension {module}: {error}") from error
    if loaded.__file__ != str(module):
        raise ValueError(f"unexpected ArenaPlan import: {loaded.__file__}")


def sources(root: Path, source: Path) -> tuple[str, ...]:
    """Bind replay to the local builder, its receipt and the actual binary."""
    module = _verify(root, source, _directory(root, source))
    return (_BUILDER, module.relative_to(root).as_posix(),
            module.with_name("build.sha256").relative_to(root).as_posix())
