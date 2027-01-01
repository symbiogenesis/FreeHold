# SPDX-License-Identifier: Apache-2.0
"""Compiler and mutation-test mechanics shared by the native C17 suites."""

import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from pathlib import Path

from tests.harness import TOOLS, ensure
from vos import toolenv

C17_BASE_FLAGS = ("-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes")
_C17_FLAGS = (*C17_BASE_FLAGS, "-pedantic")
_SANITIZERS = ("-fsanitize=address,undefined", "-fno-omit-frame-pointer")
SANITIZER_FLAGS = (*_C17_FLAGS, *_SANITIZERS)


def _run(argv: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def supports_flags(compiler: str, flags: Sequence[str], scratch: Path, *,
                   name: str = "_probe", run: bool = True) -> bool:
    """Compile a smoke probe and, when required, check that its runtime works."""
    binary = scratch / name
    source = scratch / f"{name}.c"
    source.write_text("int main(void) { return 0; }\n", encoding="utf-8", newline="\n")
    built = _run([compiler, *flags, str(source), "-o", str(binary)], timeout=30)
    return built.returncode == 0 and (not run or _run([str(binary)], timeout=30).returncode == 0)


def select_sanitizer_compiler(scratch: Path, preference: Sequence[str]) -> tuple[str, list[str]]:
    """Choose the first compiler that can link the suite's sanitizer probe."""
    flags = [*C17_BASE_FLAGS, *_SANITIZERS]
    for name in preference:
        compiler = shutil.which(name)
        if compiler is not None and supports_flags(compiler, flags, scratch, name="probe", run=False):
            return compiler, flags
    raise AssertionError("no C17 compiler with ASan/UBSan runtime available in Linux guest")


@contextmanager
def c17_workspace(*, prefix: str, directory: str = "c-tests") -> Generator[tuple[Path, str, str]]:
    """Provide a private build directory, Clang and GCC with working sanitizers."""
    clang = shutil.which("clang")
    gcc = shutil.which("gcc")
    if clang is None:
        raise AssertionError("clang is required in Linux guest")
    if gcc is None:
        raise AssertionError("gcc is required in Linux guest")

    work = toolenv.environment(TOOLS.parent, sys.platform).parent / directory
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=prefix, dir=work) as td:
        scratch = Path(td)
        ensure(supports_flags(gcc, SANITIZER_FLAGS, scratch), "gcc ASan/UBSan runtime required")
        yield scratch, clang, gcc


def compile_support_objects(scratch: Path, compile_args: Sequence[str],
                            supporting_sources: Sequence[Path]) -> list[str]:
    """Compile each supporting translation unit once for this suite and configuration."""
    support_objects: list[str] = []
    # Each mutant replaces only the primary translation unit. Compile the unchanged
    # units with the same sanitizer flags once and keep their original link order.
    for index, support in enumerate(supporting_sources):
        obj = str(scratch / f"support_{index}.o")
        built = _run([*compile_args, "-c", str(support), "-o", obj])
        ensure(built.returncode == 0, f"failed to compile {support}: {built.stderr}")
        support_objects.append(obj)
    return support_objects


def check_c17_baselines(
    scratch: Path, clang: str, gcc: str, *, source: Path,
    include_dirs: Sequence[Path], supporting_sources: Sequence[Path],
    binaries: tuple[str, str], success: str,
) -> tuple[list[str], list[str]]:
    """Run both baselines and return the sanitizer command and ordered objects for mutants."""
    include_args = [f"-I{path}" for path in include_dirs]
    clang_binary, gcc_binary = binaries
    binary = scratch / clang_binary
    built = _run([clang, *_C17_FLAGS, *include_args, str(source),
                  *map(str, supporting_sources), "-o", str(binary)])
    ensure(built.returncode == 0, f"clang strict C17 build failed: {built.stderr}")
    ran = _run([str(binary)])
    ensure(ran.returncode == 0 and success in ran.stdout,
           f"clang test run failed: {ran.stderr or ran.stdout}")

    gcc_args = [gcc, *SANITIZER_FLAGS, *include_args]
    support_objects = compile_support_objects(scratch, gcc_args, supporting_sources)

    binary = scratch / gcc_binary
    built = _run([*gcc_args, str(source), *support_objects, "-o", str(binary)])
    ensure(built.returncode == 0, f"gcc ASan/UBSan build failed: {built.stderr}")
    ran = _run([str(binary)])
    ensure(ran.returncode == 0 and success in ran.stdout,
           f"gcc ASan/UBSan test run failed: {ran.stderr or ran.stdout}")
    return gcc_args, support_objects


def _check_mutant(scratch: Path, compile_args: Sequence[str], support_objects: Sequence[str],
                  label: str, mutated_source: str, expected_diag: str | None = None) -> None:
    mutant_c = scratch / f"mutant_{label}.c"
    mutant_c.write_text(mutated_source, encoding="utf-8", newline="\n")
    mutant_bin = scratch / f"mutant_{label}"
    built = _run([*compile_args, str(mutant_c), *support_objects, "-o", str(mutant_bin)])
    ensure(built.returncode == 0, f"stillborn mutant {label}: {built.stderr}")
    ran = _run([str(mutant_bin)])
    if expected_diag is None:
        ensure(ran.returncode != 0, f"mutant survived: {label}")
    else:
        ensure(ran.returncode != 0 and expected_diag in ran.stderr,
               f"mutant survived or missed expected diagnostic ({label}): {ran.stderr or ran.stdout}")


def check_replacement_mutants(
    scratch: Path, compile_args: Sequence[str], support_objects: Sequence[str],
    source: str, mutants: Sequence[tuple[str, str, str]],
) -> None:
    """Require each unique replacement to compile and its executable to reject it."""
    for label, target, replacement in mutants:
        ensure(source.count(target) == 1, f"mutant target missing or non-unique: {label}")
        _check_mutant(scratch, compile_args, support_objects, label, source.replace(target, replacement, 1))


def replacement_mutants(
    source: str, specs: Sequence[tuple[str, str, str, str]],
) -> list[tuple[str, str, str]]:
    """Apply each named edit independently and retain its expected diagnostic."""
    controls: list[tuple[str, str, str]] = []
    for label, before, after, expected_diag in specs:
        ensure(source.count(before) == 1, f"mutant anchor missing or non-unique ({label}): {before!r}")
        controls.append((label, source.replace(before, after, 1), expected_diag))
    return controls


def check_c17_controls(
    scratch: Path, clang: str, gcc: str, *,
    source: Path, include_dirs: Sequence[Path], supporting_sources: Sequence[Path],
    binaries: tuple[str, str], success: str,
    mutants: Callable[[str], list[tuple[str, str, str]]], minimum_mutants: int,
) -> None:
    """Run the two baseline builds, then require compiled mutants to fail as specified."""
    gcc_args, support_objects = check_c17_baselines(
        scratch, clang, gcc, source=source, include_dirs=include_dirs, supporting_sources=supporting_sources,
        binaries=binaries, success=success,
    )
    controls = mutants(source.read_text(encoding="utf-8"))
    ensure(len(controls) >= minimum_mutants, f"expected >= {minimum_mutants} mutants, got {len(controls)}")
    for label, mutated_source, expected_diag in controls:
        _check_mutant(scratch, gcc_args, support_objects, label, mutated_source, expected_diag)
