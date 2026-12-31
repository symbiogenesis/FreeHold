# SPDX-License-Identifier: Apache-2.0
"""Exercise the contained typed store and independent base-image reader."""

import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tests import test_checked_state_tx as tx
from tests import test_package_admission as packages
from tests.harness import Case, ensure
from tests.host_c import SANITIZER_FLAGS, compile_support_objects
from vos import checked_state_tx, storage_integrity_cases, toolenv

ROOT = Path(__file__).resolve().parents[2]
STORAGE = ROOT / "components/storage"
TRANSACTOR = ROOT / "components/transactor"


def _controls(source: str) -> list[tuple[str, str, str]]:
    controls: list[tuple[str, str, str]] = []
    for label, before, after, diagnostic in (
        ("parent", "!equal_address(digest.bytes, &path[i])",
         "(i == steps && !equal_address(digest.bytes, &path[i]))", "status == expected"),
        ("link", "if (child == children)", "if (child > children)", "status == expected"),
        ("target", "!equal_address(digest.bytes, requested)",
         "!equal_address(digest.bytes, &path[i])", "status == expected"),
        ("budget", "steps > walk_depth", "steps > VOS_TX_MAX_WALK_DEPTH", "status == expected"),
        ("surplus", "object_count != steps + 1u", "object_count < steps + 1u", "status == expected"),
        ("encoding", "length != VOS_BASE_HEADER_BYTES + payload",
         "length < VOS_BASE_HEADER_BYTES + payload", "status == expected"),
        ("early_output", "return VOS_TX_ERR_BUFFER;",
         "out[0] = object[VOS_BASE_HEADER_BYTES]; return VOS_TX_ERR_BUFFER;", "memcmp(actual, wanted"),
        ("length", "return VOS_TX_ERR_HASH_MISMATCH;",
         "*out_len = 0u; return VOS_TX_ERR_HASH_MISMATCH;", "written == SIZE_MAX"),
    ):
        ensure(source.count(before) == 1, f"storage reader control drift: {label}")
        controls.append((label, source.replace(before, after, 1), diagnostic))
    return controls


def _persisted_proposal(root: Path) -> Path:
    artifact = packages._artifact(root, "service")
    context = packages._context(artifact)
    boot = tx._Boot()
    key = b"storage-handoff-fixture"
    slots = checked_state_tx.CheckedSlots(root, key, boot)
    selected = slots.initialize(b"initial image", b"initial description")
    proposal = root / "reopened.bin"
    for version in (2, 3):
        checks = packages._Checks({artifact.identity: context})
        requests = packages._requests((artifact,), (context,), base=0x80000000 + 4096 * version)
        image = packages._image(root, requests)
        generation = f"generation {version}".encode()
        selected = slots.install(selected, requests, image, generation, checks.checkers())
        ensure(checks.packages == ([artifact.identity] if version == 2 else []), "package reuse drift")
        ensure(checks.layouts == [requests[0].placement.base] and
               checks.linkages == checks.generations == [generation], "missing fresh checks")
        slots = checked_state_tx.CheckedSlots(root, key, boot)
        restored = slots.restore(selected)
        if version == 3:
            proposal.write_bytes((root / "checked-a").read_bytes()[:112] + restored.snapshot
                                 + hashlib.sha256(image).digest() + hashlib.sha256(generation).digest())
    return proposal


def _native() -> None:
    clang = shutil.which("clang")
    gcc = shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("storage integrity controls require Clang and GCC")
    work = toolenv.environment(ROOT, sys.platform).parent / "storage-integrity-tests"
    work.mkdir(parents=True, exist_ok=True)
    supporting = [STORAGE / "src" / f"{name}.c" for name in (
        "storage_base_extent", "crypto_core", "node_image", "tree_image", "tree_update",
        "typed_entry", "typed_tree", "resident_reads",
    )]
    supporting.extend((TRANSACTOR / "src/transactor.c", STORAGE / "host/storage_integrity.c"))
    reader = STORAGE / "src/storage_integrity.c"
    publisher = STORAGE / "src/storage_publish.c"
    includes = [f"-I{STORAGE / 'include'}", f"-I{TRANSACTOR / 'include'}"]
    with tempfile.TemporaryDirectory(prefix="reader-", dir=work) as directory:
        scratch = Path(directory)
        proposal = _persisted_proposal(scratch)

        def execute(label: str, args: list[str], expected: str = "") -> None:
            binary = scratch / label
            built = subprocess.run([*args, "-o", str(binary)], capture_output=True, text=True,
                                   check=False, timeout=90)
            ensure(built.returncode == 0, f"{label} did not compile: {built.stderr}")
            options = [] if expected else ["--export-path"]
            ran = subprocess.run([str(binary), str(proposal), *options], capture_output=True, text=True,
                                 check=False, timeout=60)
            if expected:
                ensure(ran.returncode != 0 and expected in ran.stderr,
                       f"{label} survived or missed its diagnostic: {ran.stderr or ran.stdout}")
            else:
                ensure(ran.returncode == 0 and "storage integrity: ok" in ran.stdout,
                       f"{label} failed: {ran.stderr or ran.stdout}")
                storage_integrity_cases.campaigns(ran.stdout, proposal.read_bytes())

        execute("strict", [clang, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror",
                           "-Wstrict-prototypes", "-pedantic", *includes,
                           *map(str, supporting), str(publisher), str(reader)])
        checked = [gcc, *SANITIZER_FLAGS, *includes]
        # GCC diagnoses zero-size destinations after inlining the publisher's
        # checked frame loop under sanitizers. Keep the calls in that unit.
        publisher_work = scratch / "publisher"
        publisher_work.mkdir()
        objects = compile_support_objects(publisher_work, [*checked, "-fno-inline"], [publisher])
        objects.extend(compile_support_objects(scratch, checked, supporting))
        execute("sanitized", [*checked, *objects, str(reader)])
        for label, source, diagnostic in _controls(reader.read_text(encoding="utf-8")):
            candidate = scratch / f"{label}.c"
            candidate.write_text(source, encoding="utf-8", newline="\n")
            execute(label, [*checked, *objects, str(candidate)], diagnostic)


def cases() -> list[Case]:
    return [Case("typed extent delivery and boot-root integrity checks", _native, lane="guest")]
