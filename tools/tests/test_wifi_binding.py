# SPDX-License-Identifier: Apache-2.0
"""Run the [Wi-Fi fixture](../../components/storage/test/wifi_binding.c) through
[Fresh publication and recovery](../../components/storage/README.md#authenticated-publication-and-reopen).
Mutate only the scripted owner and require a failure at the intended check.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from tests.host_c import compile_support_objects
from vos import toolenv

STORAGE = TOOLS.parent / "components/storage"
FIXTURE = STORAGE / "test/wifi_binding.c"
SOURCES = ("crypto_core", "node_image", "tree_image", "tree_update", "typed_entry",
           "typed_tree", "resident_reads", "storage_publish")


def _mutants(source: str) -> list[tuple[str, str, str]]:
    controls = []
    for name, before, after, failure in (
        ("wrong-network", "evidence.network == pending.network", "1", "!finish(&f, reply,"),
        ("wrong-candidate", "evidence.credential == pending.credential", "1", "!finish(&f, reply,"),
        ("stale-version", "evidence.version == pending.version", "1", "!finish(&f, reply,"),
        ("failed-join", "return authenticated &&", "return (authenticated || 1) &&", "!finish(&f, reply,"),
        ("stale-attempt", " || evidence.handle != pending.handle", "", "!finish(&f, late,"),
        ("wrong-binding", "publish(f, pending.credential, cut)", "publish(f, SAVED, cut)",
         "recovered(&f, sealed ? CANDIDATE"),
        ("early-ack", "return vos_storage_reserve", "if (cut) { return 1; }\n    return vos_storage_reserve",
         "finish(&f, replacement, 1, cut) == acknowledged"),
        ("retain-after-forget", "return publish(f, 0u, cut);", "return publish(f, SAVED, cut);",
         "recovered(&f, sealed ? 0u"),
    ):
        ensure(source.count(before) == 1, f"ambiguous or missing {name} control")
        controls.append((name, source.replace(before, after), failure))
    return controls


def _binding() -> None:
    clang, gcc = shutil.which("clang"), shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("native Wi-Fi binding controls require clang and gcc")
    common = ["-std=c17", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", "-pedantic",
              "-I" + str(STORAGE / "include")]
    flags = [gcc, *common, "-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             "-fno-sanitize-recover=all"]
    work = toolenv.environment(TOOLS.parent, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="wifi-binding-", dir=work) as directory:
        scratch = Path(directory)
        sources = [STORAGE / "src" / f"{name}.c" for name in SOURCES]
        baseline = scratch / "wifi_clang"
        built = subprocess.run([clang, *common, "-O2", str(FIXTURE), *map(str, sources), "-o", str(baseline)],
                               capture_output=True, text=True, timeout=60, check=False)
        ensure(built.returncode == 0, built.stderr)
        ran = subprocess.run([str(baseline)], capture_output=True, text=True, timeout=30, check=False)
        ensure(ran.returncode == 0 and ran.stdout.strip() == "wifi binding: ok", ran.stderr or ran.stdout)
        objects = compile_support_objects(scratch, flags, sources)
        original = FIXTURE.read_text(encoding="utf-8")
        for name, source, expected in [("baseline", original, ""), *_mutants(original)]:
            path = scratch / f"{name}.c"
            path.write_text(source, encoding="utf-8", newline="\n")
            binary = scratch / name
            built = subprocess.run([*flags, str(path), *objects, "-o", str(binary)],
                                   capture_output=True, text=True, timeout=30, check=False)
            ensure(built.returncode == 0, f"{name} did not compile: {built.stderr}")
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30, check=False)
            if expected:
                ensure(result.returncode == 1 and result.stderr.startswith(expected),
                       f"{name} survived or missed its assertion: {result.stderr}")
            else:
                ensure(result.returncode == 0 and result.stdout.strip() == "wifi binding: ok",
                       result.stderr or result.stdout)


def cases() -> list[Case]:
    return [Case("saved Wi-Fi credential replacement, offline forget and sealed recovery", _binding, lane="guest")]
