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
PIO = STORAGE / "src/storage_typed_pio.c"
RESIDENT = STORAGE / "src/resident_reads.c"
SWEEP = STORAGE / "host/resident_sweep.c"
FIXTURE = ROOT / "tools/tests/fixtures/storage/typed-device-20261204.json"
RECORDING = ROOT / "docs/implementation/retained-evidence/m53d-two-volume-pio-20261204"
COMMON = (
    "node_image.c", "tree_image.c", "tree_update.c", "typed_tree.c",
    "resident_scalar.c", "crypto_core.c", "storage_publish.c", "storage_typed_device.c",
    "storage_pio.c",
)
FIXED = ("-DVOS_STORAGE_FIXED_TYPED_PIO",)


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


def _compile(cc: str, flags: tuple[str, ...], output: Path, *sources: Path) -> None:
    built = subprocess.run(
        [cc, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror",
         "-Wstrict-prototypes", "-pedantic", "-DVOS_HOST_MODEL", *flags, f"-I{STORAGE / 'include'}",
         f"-I{ROOT / 'kernel/include'}", f"-I{ROOT / 'components/supervisor/include'}",
         *sources, "-o", output],
        capture_output=True, text=True, check=False, timeout=60,
    )
    ensure(built.returncode == 0, f"{output}: stillborn build supplies no rejection: {built.stderr}")


def _build(cc: str, directory: Path, flags: tuple[str, ...],
           codec: Path = CODEC, pio: Path = PIO, sweep: Path = SWEEP, resident: Path = RESIDENT) -> Path:
    directory.mkdir()
    # Reuse one relocatable fixture per dispatch mode across the controls.
    common = directory.parent / ("fixed.o" if flags == FIXED else "callback.o")
    if not common.exists():
        _compile(cc, (*flags, "-r"), common,
                 ROOT / "kernel/src/context.c", ROOT / "kernel/src/effects.c",
                 ROOT / "components/supervisor/src/supervisor.c", ROOT / "components/supervisor/src/effects.c",
                 ROOT / "components/supervisor/src/manifest.c",
                 *(STORAGE / "src" / source for source in COMMON), STORAGE / "host/typed_device.c")
    # Only the mutated translation unit needs recompilation within this run.
    objects = [common]
    for source, original in ((codec, CODEC), (pio, PIO), (sweep, SWEEP), (resident, RESIDENT)):
        obj = (common.with_suffix(f".{original.stem}.o") if source == original
               else directory / f"{original.stem}.o")
        if not obj.exists():
            _compile(cc, (*flags, f"-I{STORAGE / 'host'}", "-c"), obj, source)
        objects.append(obj)
    binary = directory / "typed-storage-device"
    _compile(cc, flags, binary, *objects)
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


def _version_controls(cc: str, work: Path) -> None:
    source = PIO.read_text(encoding="utf-8")
    versions = (
        ("no-original-pin", "receipt->pinned == 1u &&", "",
         "!vos_storage_typed_verify_retained_pio(&early"),
        ("unsigned-pin", "put_le32(record + 48u, receipt->pinned);", "put_le32(record + 48u, 0u);",
         "!vos_storage_typed_verify_retained_pio(&early"),
        ("system-predecessor", "store->crypto_slot != VOS_CRYPTO_DOMAIN_USER ||", "",
         "old, &first.identity, payload, sizeof(payload)) == user"),
        ("no-successor-check", "resident_pinned(store, identity->generation);", "1;",
         "VOS_CRYPTO_DOMAIN_USER, FRESH_SUCCESSOR"),
        ("multiple-generations", "store->committed_generation - identity->generation == 1u", "1",
         "VOS_CRYPTO_DOMAIN_USER, SECOND_COMMIT"),
        ("no-admitted-digest",
         "copy_bytes(record + 52u + VOS_STORAGE_TYPED_KEY_BYTES + VOS_CRYPTO_DIGEST_BYTES,\n"
         "               digest, VOS_CRYPTO_DIGEST_BYTES);",
         "(void)digest; zero_bytes(record + 52u + VOS_STORAGE_TYPED_KEY_BYTES + VOS_CRYPTO_DIGEST_BYTES, "
         "VOS_CRYPTO_DIGEST_BYTES);",
         "!vos_storage_typed_verify_retained_pio( old, &first.identity, replacement"),
        ("no-current-digest", "!equal_bytes_ct(digest, extent.content_digest, sizeof(digest))", "0",
         "VOS_CRYPTO_DOMAIN_USER, REWRITE_KEY"),
        ("allow-deletion", "if (status != VOS_TREE_FOUND ||",
         "if (status == VOS_TREE_MISSING) return 1;\n    if (status != VOS_TREE_FOUND ||",
         "VOS_CRYPTO_DOMAIN_USER, DELETE_KEY"),
    )
    recovery = (
        ("ignore-shared-reset", "receipt->pio->device->requires_reset != 0u", "0",
         "check_transfer(peer->owner, &peer->holders[h], peer->pending[h], &peer->env->fresh[h], NULL)"),
        ("ignore-reopen", "put_le64(record + 16u, receipt->pio->open_epoch);",
         "put_le64(record + 16u, 0u);", "!vos_storage_typed_verify_retained_pio(old, &old->identity, reused_bytes"),
        ("no-reopen-advance", "++pio->open_epoch;", "",
         "env->pio.open_epoch == epoch + 1u"),
    )
    for command, variants in (("versions", versions), ("recovery", recovery)):
        for name, before, after, oracle in variants:
            ensure(source.count(before) == 1, f"{name}: expected one typed PIO edit site")
            mutated = work / f"{name}.c"
            mutated.write_text(source.replace(before, after), encoding="utf-8", newline="\n")
            binary = _build(cc, work / name, FIXED, pio=mutated)
            rejected = subprocess.run([binary, command], cwd=binary.parent, capture_output=True,
                                      text=True, check=False, timeout=20)
            ensure(rejected.returncode == 1 and oracle in rejected.stderr,
                   f"{name}: compiled defect survived or missed its oracle: {rejected.stderr}")


def _dispatch_controls(cc: str, work: Path) -> None:
    source = RESIDENT.read_text(encoding="utf-8")
    exact = "vos_storage_typed_verify_resident_pio(verification, &id, snapshot, resident_length)"
    retained = "vos_storage_typed_verify_retained_pio(verification, &id, snapshot, resident_length)"
    for name, before, after, oracle in (
        ("relax-exact", exact, retained, "old, VERIFY_EXACT, NULL"),
        ("drop-retained", retained, exact, "user ? payload : NULL"),
        ("unknown-policy", "else if (verify == VOS_RESIDENT_RETAINED)",
         "else if (verify != VOS_RESIDENT_EXACT)", "(vos_resident_verifier)3u, NULL"),
        ("ignore-exact-failure", f"if (!{exact}) return 0;", f"(void){exact};", "current, NULL, VERIFY_EXACT, NULL"),
        ("ignore-retained-failure", f"if (!{retained}) return 0;", f"(void){retained};",
         "current, NULL, VERIFY_RETAINED, NULL"),
    ):
        ensure(source.count(before) == 1, f"{name}: expected one resident dispatch edit site")
        mutated = work / f"{name}.c"
        mutated.write_text(source.replace(before, after), encoding="utf-8", newline="\n")
        binary = _build(cc, work / name, FIXED, resident=mutated)
        rejected = subprocess.run([binary, "versions"], cwd=binary.parent, capture_output=True,
                                  text=True, check=False, timeout=20)
        ensure(rejected.returncode == 1 and oracle in rejected.stderr,
               f"{name}: compiled defect survived or missed its oracle: {rejected.stderr}")


def _sweep_controls(cc: str, work: Path) -> None:
    source = SWEEP.read_text(encoding="utf-8")
    for name, before, after, oracle in (
        ("skip-saved", "!slots_empty(unit->saved, sizeof(unit->saved) / sizeof(unit->saved[0])) ||",
         "", "sweep_controls(&s, 0)"),
        ("omit-owned", "unit->owned_count == 1u &&", "", "sweep_controls(&s, 0)"),
        ("ignore-publication", "(s->bitmap & k->retired_mask) != k->retired_mask ||",
         "", "sweep_controls(&s, 0)"),
        ("premature-release", "s->attempt.phase != SWEPT",
         "(s->attempt.phase != SWEPT && s->attempt.phase != VOS_RESIDENT_SCALAR_COMPLETE)",
         "!vos_resident_native_release(&s)"),
        ("no-final-pass", "if (!swept(s)) return 0;\n    struct vos_resident_owner",
         "struct vos_resident_owner", "sweep_controls(&s, 1)"),
        ("grant-after-release", "vos_resident_grants(owner, 0u);", "",
         "owner->common.grants == 0u"),
        ("snapshot-residue", "memset(&s->attempt.closed, 0, sizeof(s->attempt.closed));", "",
         "memcmp(s.attempt.closed.backing[i].bytes, zero"),
    ):
        ensure(source.count(before) == 1, f"{name}: expected one resident sweep edit site")
        mutated = work / f"{name}.c"
        mutated.write_text(source.replace(before, after), encoding="utf-8", newline="\n")
        binary = _build(cc, work / name, FIXED, sweep=mutated)
        rejected = subprocess.run([binary, "reuse"], cwd=binary.parent, capture_output=True,
                                  text=True, check=False, timeout=20)
        ensure(rejected.returncode == 1 and oracle in rejected.stderr,
               f"{name}: compiled defect survived or missed its oracle: {rejected.stderr}")


def _native() -> None:
    cc = shutil.which("cc")
    if cc is None:
        raise AssertionError("native C compiler unavailable")
    image, damaged = _predecessor()
    with tempfile.TemporaryDirectory() as tmp:
        results: list[tuple[str, bytes, bytes]] = []
        for mode, flags in (("callback", ()), ("fixed", FIXED)):
            directory = Path(tmp) / mode
            binary = _build(cc, directory, flags)
            for command, data in (("recover", image), ("recover-corrupt", damaged)):
                (directory / "readback.bin").write_bytes(data)
                _run(binary, command)
            output = _run(binary)
            ensure("typed resident versions:" in output, f"{mode}: missing resident verdict")
            ensure("paired resident recovery:" in output, f"{mode}: missing shared-device recovery verdict")
            _run(binary, "publish")
            results.append((output, (directory / "initial.bin").read_bytes(),
                            (directory / "publication.bin").read_bytes()))
            print(f"{mode}: {output.rstrip()}")
        ensure(results[0] == results[1], "fixed PIO dispatch changed ordered publication or wire bytes")
        _codec_drift(cc, Path(tmp), image)
        _dispatch_controls(cc, Path(tmp))
        _version_controls(cc, Path(tmp))
        _sweep_controls(cc, Path(tmp))


def cases() -> list[Case]:
    return [Case("storage_typed_device_crash_prefixes", _native, lane="guest")]
