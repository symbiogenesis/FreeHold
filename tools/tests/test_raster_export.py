# SPDX-License-Identifier: Apache-2.0
"""Cross-check the complete native queue-to-output path against an independent projection."""

import json
import shutil
import struct
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

from tests.harness import Case, ensure
from tests.host_c import check_c17_controls
from vos import toolenv
from vos.raster_export import Crop, Raster, decode_export, project

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "components/trusted-screen"
FULL = (0, 0, 3, 2)
# Input order is BGRA. The first sample is invisible, the last is opaque.
SAMPLES = bytes.fromhex("03020100 56a25701 00fe997f ff000080 101218fe 332211ff")


def source(*, flags: int = 40, raw: bytes = SAMPLES, label: bytes = b"",
           tail: bytes = b"", width: int = 3, height: int = 2) -> bytes:
    return (bytes((len(label), 0, 2)) + bytes(9) + struct.pack("<HHBB", width, height, 32, flags)
            + label + raw + tail)


def _valid() -> Iterator[tuple[bytes, Crop]]:
    for flags in (8, 24, 40, 56):
        for x in range(3):
            for y in range(2):
                for width in range(1, 4 - x):
                    for height in range(1, 3 - y):
                        yield source(flags=flags), (x, y, width, height)
    yield source(label=b"GPS 1,2"), FULL
    yield source(label=b"comment", tail=b"thumbnail"), FULL
    yield source(label=bytes(range(255)), tail=bytes(range(256))), FULL
    yield source(raw=b"\xfa\xfb\xfc" + SAMPLES[3:]), FULL
    yield source(raw=SAMPLES[:-2] + b"\x12\xff"), FULL
    # All 65,536 channel/alpha combinations, including every rounding boundary.
    for start in range(0, 256, 16):
        values = bytes(n for a in range(start, start + 16)
                       for c in range(256) for n in (c, 255 - c, c, a))
        yield source(raw=values, width=64, height=64), (0, 0, 64, 64)


def _invalid() -> Iterator[tuple[bytes, Crop]]:
    raw = source(label=b"data")
    for length in range(len(raw)):
        yield raw[:length], FULL
    for i in range(1, 17):
        yield raw[:i] + bytes((raw[i] ^ 128,)) + raw[i+1:], FULL
    for flags in range(256):
        if flags not in (8, 24, 40, 56):
            yield source(flags=flags), FULL
    yield source(tail=bytes(257)), FULL
    yield source(width=65, height=1, raw=bytes(260)), (0, 0, 1, 1)
    for crop in ((0, 0, 0, 1), (0, 0, 3, 0), (1, 0, 3, 2), (0, 1, 3, 2),
                 (65535, 0, 1, 1), (1, 1, 65535, 1)):
        yield source(), crop


def _projection() -> None:
    expected = project(source(), FULL)
    ensure(expected.rgb[:3] == bytes([255] * 3) and expected.rgb[-3:] == b"\x11\x22\x33",
           "endpoint colors")
    for raw, crop in _valid():
        raster = project(raw, crop)
        ensure(decode_export(raster.canonical()) == raster, "export changed the preview")
    for raw in (source(label=b"GPS"), source(tail=b"comment"), source(tail=b"thumbnail"),
                source(raw=b"\xff\xfe\xfd" + SAMPLES[3:])):
        ensure(project(raw, FULL).canonical() == expected.canonical(), "hidden data leaked")
    changed = source(raw=SAMPLES[:-2] + b"\x12\xff")
    ensure(project(changed, FULL) != expected, "visible pixel ignored")
    for raw, crop in _invalid():
        try:
            project(raw, crop)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid source or crop: {raw[:18]!r}, {crop}")
    good = expected.canonical()
    for bad in (good + b"x", good[:-1], good[:17] + b"\x00" + good[18:], source()):
        try:
            decode_export(bad)
        except ValueError:
            continue
        raise AssertionError("accepted noncanonical output")


def _mutants(code: str) -> list[tuple[str, str, str]]:
    seeds = (
        ("invisible", "const uint32_t alpha = bgra[3];",
         "const uint32_t alpha = bgra[3] | 1u;", "memcmp(pixels.rgb"),
        ("wrong_recipient", "a->recipient == b->recipient", "true", "&binding, &endpoint) == 0"),
        ("stale_generation", "queue->generation != live->request.handle.generation",
         "queue->generation == 0", "&binding, &endpoint) == 0"),
        ("rebound_endpoint", "same_binding(&endpoint->authority, live)",
         "same_binding(live, live)", "&binding, &endpoint) == 0"),
        ("different_preview", "difference == 0", "difference != 255", "&binding, &endpoint) == 0"),
        ("replayed_review", "a->handle.serial == b->handle.serial", "true", "&binding, &endpoint) == 0"),
        ("retain_grant", "    vos_raster_cancel(service);\n    return written;",
         "    service->pending = true;\n    return written;", "!service.pending"),
        ("short_buffer", "endpoint->capacity >= 18 + count", "endpoint->capacity >= 17 + count",
         "&binding, &endpoint) == 0"),
    )
    controls: list[tuple[str, str, str]] = []
    for name, before, after, message in seeds:
        ensure(code.count(before) == 1, f"missing seed {name}")
        controls.append((name, code.replace(before, after), message))
    # A covert bit can cross the otherwise unchanged call boundary in shared state.
    hidden = code.replace("static bool dimensions", "static uint8_t hidden;\nstatic bool dimensions")
    hidden = hidden.replace("pixels->width = crop.width;",
                            "hidden = source[0] & 1u;\n    pixels->width = crop.width;")
    hidden = hidden.replace("out[2] = 2;", "out[2] = 2; out[3] = hidden;")
    controls.append(("extra_bit", hidden, "memcmp(wire"))
    return controls


def _record(raw: bytes, crop: Crop, raster: Raster | None) -> bytes:
    wire = b"" if raster is None else raster.canonical()
    preview = b"" if raster is None else raster.rgb
    return struct.pack("<6H", len(raw), len(wire), *crop) + raw + preview + wire


def _native() -> None:
    clang = shutil.which("clang")
    gcc = shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("native raster checks require both host compilers")
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="raster-", dir=work) as directory:
        scratch = Path(directory)
        records = [_record(raw, crop, project(raw, crop)) for raw, crop in _valid()]
        records.extend(_record(raw, crop, None) for raw, crop in _invalid())
        corpus = scratch / "cases.bin"
        corpus.write_bytes(b"".join(records))
        (scratch / "raster_vectors.h").write_text(
            f"#define RASTER_CASES {json.dumps(str(corpus))}\n"
            f"#define RASTER_COUNT {len(records)}u\n", encoding="utf-8",
        )
        check_c17_controls(
            scratch, clang, gcc, source=COMPONENT / "src/raster_export.c",
            include_dirs=(COMPONENT / "include", scratch),
            supporting_sources=(COMPONENT / "src/consent_queue.c",
                                COMPONENT / "test/test_raster_export.c"),
            binaries=("raster_clang", "raster_gcc"), success="raster_export: ok",
            mutants=_mutants, minimum_mutants=9,
        )


def _branches() -> None:
    """A silent branch on the source ID must fail independently of byte equality."""
    clang = shutil.which("clang")
    if clang is None:
        raise RuntimeError("native coverage requires Clang")
    compiler = [clang, "-std=c17", "-O0", "-Wall", "-Wextra", "-Wstrict-prototypes",
                "-Werror", "-pedantic", f"-I{COMPONENT / 'include'}"]
    source_path = COMPONENT / "src/raster_export.c"
    source_code = source_path.read_text(encoding="utf-8")
    changed = source_code.replace("static bool dimensions", "static uint8_t hidden;\nstatic bool dimensions")
    changed = changed.replace("pixels->width = crop.width;",
                              "hidden = source[0] ? source[18] : 0;\n    pixels->width = crop.width;")
    changed = changed.replace("out[2] = 2;", "out[2] = 2;\n"
                              "    if (hidden) { volatile uint8_t seen = out[2]; (void)seen; }")
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="raster-branches-", dir=work) as directory:
        scratch = Path(directory)
        mutant = scratch / "changed.c"
        mutant.write_text(changed, encoding="utf-8")
        for source_file in (source_path, mutant):
            obj = scratch / "raster.o"
            binary = scratch / "trial"
            for args in (["-fsanitize-coverage=trace-pc-guard", "-c", str(source_file), "-o", str(obj)],
                         [str(obj), str(COMPONENT / "test/test_raster_branches.c"),
                          str(COMPONENT / "src/consent_queue.c"), "-o", str(binary)]):
                built = subprocess.run([*compiler, *args], capture_output=True, text=True, timeout=60, check=False)
                ensure(built.returncode == 0, f"branch trial did not compile: {built.stderr}")
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60, check=False)
            if source_file == source_path:
                ensure(run.returncode == 0, f"native branch mismatch: {run.stderr}")
            else:
                ensure(run.returncode == 1 and run.stderr == "hidden input changed branch trace\n",
                       f"hidden branch survived or failed another check: {run.stderr}")


def cases() -> list[Case]:
    return [Case("raster_reference_and_refusals", _projection),
            Case("raster_native_queue_handoff", _native, lane="guest"),
            Case("raster_hidden_control_flow", _branches, lane="guest")]
