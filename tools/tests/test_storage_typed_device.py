# SPDX-License-Identifier: Apache-2.0
"""Run the typed storage device layout and recovery controls."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True
ROOT = Path(__file__).resolve().parents[2]
STORAGE = ROOT / "components/storage"
CODEC = STORAGE / "src/typed_entry.c"
FIXTURE = ROOT / "tools/tests/fixtures/storage/typed-device-20261204.json"
RECORDING = ROOT / "docs/implementation/retained-evidence/m53d-two-volume-pio-20261204"
SOURCES = (
    "node_image.c", "tree_image.c", "tree_update.c", "typed_entry.c", "typed_tree.c",
    "resident_reads.c", "crypto_core.c", "storage_publish.c", "storage_typed_device.c",
    "storage_pio.c", "storage_typed_pio.c",
)


def _predecessor() -> tuple[bytes, bytes]:
    """Check the [predecessor images](../../docs/implementation/storage-recovery-policy.md#predecessor-interpretation)
    against the target reader's recorded bytes before invoking any current publisher.
    """
    blocks = json.loads(FIXTURE.read_bytes(), object_pairs_hook=unique_object)
    ensure(isinstance(blocks, list) and len(blocks) == 64 and
           all(isinstance(block, str) and len(block) == 256 for block in blocks),
           "expected 64 hex-encoded 128-byte predecessor blocks")
    image = bytes.fromhex("".join(blocks))
    ensure(len(image) == 8192, "wrong predecessor image size")
    damaged = bytearray(image)
    damaged[31 * 128] ^= 1
    results = json.loads(read_record(RECORDING / "report.json"), object_pairs_hook=unique_object)["results"]
    for name, data in (("reopen", image), ("corrupt", damaged)):
        record = results[name]
        ensure(len(data) == record["returned_bytes"] and digest_bytes(data) == record["returned_sha256"],
               f"predecessor {name} differs from the recorded target readback")
    return image, bytes(damaged)


def _build(cc: str, directory: Path, flags: tuple[str, ...], codec: Path = CODEC) -> Path:
    directory.mkdir()
    binary = directory / "typed-storage-device"
    built = subprocess.run(
        [cc, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror",
         "-Wstrict-prototypes", "-pedantic", *flags, f"-I{STORAGE / 'include'}",
         *(codec if source == CODEC.name else STORAGE / "src" / source for source in SOURCES),
         STORAGE / "host/typed_device.c", "-o", binary],
        capture_output=True, text=True, check=False, timeout=60,
    )
    ensure(built.returncode == 0, f"{directory.name} typed-device build failed: {built.stderr}")
    return binary


def _run(binary: Path, *args: str) -> str:
    ran = subprocess.run([binary, *args], cwd=binary.parent, capture_output=True, text=True,
                         check=False, timeout=20)
    ensure(ran.returncode == 0, f"{binary.parent.name} {args or 'campaign'} failed: {ran.stderr}")
    return ran.stdout


def _codec_drift(cc: str, work: Path, image: bytes) -> None:
    # Swap object and attribute on both sides so writing and reopening new data still agree.
    source = CODEC.read_text(encoding="utf-8")
    for old, new in (
        ("key->object, key->attribute", "key->attribute, key->object"),
        (".object = get_word(bytes + 24u", ".attribute = get_word(bytes + 24u"),
        (".attribute = get_word(bytes + 32u", ".object = get_word(bytes + 32u"),
    ):
        ensure(source.count(old) == 1, f"expected one codec mutation site for {old}")
        source = source.replace(old, new)
    codec = work / CODEC.name
    codec.write_text(source, encoding="utf-8")
    binary = _build(cc, work / "swapped-fields", (), codec)
    (binary.parent / "readback.bin").write_bytes(image)
    rejected = subprocess.run([binary, "recover"], cwd=binary.parent, capture_output=True,
                              text=True, check=False, timeout=20)
    lookup = "vos_storage_typed_lookup(store, domain, &capture->key, &extents[index]) == VOS_TREE_FOUND"
    ensure(rejected.returncode == 1 and lookup in rejected.stderr,
           f"swapped-field codec must fail at predecessor lookup: {rejected.stderr}")
    # Publication reopens each changed prefix and checks the acknowledged payload.
    _run(binary, "publish")


def _native() -> None:
    cc = shutil.which("cc")
    if cc is None:
        raise AssertionError("native C compiler unavailable")
    image, damaged = _predecessor()
    with tempfile.TemporaryDirectory() as tmp:
        results: list[tuple[str, bytes, bytes]] = []
        for mode, flags in (("callback", ()), ("fixed", ("-DVOS_STORAGE_FIXED_TYPED_PIO",))):
            directory = Path(tmp) / mode
            binary = _build(cc, directory, flags)
            for command, data in (("recover", image), ("recover-corrupt", damaged)):
                (directory / "readback.bin").write_bytes(data)
                _run(binary, command)
            output = _run(binary)
            _run(binary, "publish")
            results.append((output, (directory / "initial.bin").read_bytes(),
                            (directory / "publication.bin").read_bytes()))
            print(f"{mode}: {output.rstrip()}")
        ensure(results[0] == results[1], "fixed PIO dispatch changed ordered publication or wire bytes")
        _codec_drift(cc, Path(tmp), image)


def cases() -> list[Case]:
    return [Case("storage_typed_device_crash_prefixes", _native, lane="guest")]
