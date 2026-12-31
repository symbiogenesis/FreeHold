# SPDX-License-Identifier: Apache-2.0
"""Compare [native reader histories](../../components/pool/native-readers.md) with each bounded client prefix."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import holdfast_handoff_census, holdfast_pool, toolenv

_FIELDS = ("live_payload", "pool_payload", "occupied_backing", "quarantined_backing")
_STATUS = {None: "ok", "ErrCapacityExhausted": "full", "ErrNotQuiescent": "busy",
           "ErrNoActiveReader": "stale", "ErrInvalidSlot": "stale", "ErrStaleGeneration": "stale"}


def _commands(spec: holdfast_pool.Record) -> str:
    """Name grants in issue order. Reuse keeps the original receipt independently addressable."""
    manifest, = spec["manifests"]
    ensure((manifest["pool_id"], manifest["capacity"], manifest["slot_bytes"]) == (0, 2, 16),
           "unknown native pool layout")
    handles = {(0, 0, 0): 0, (0, 1, 0): 1, (0, 0, 1): 2, (0, 0, 2): 3}
    labels = {"alice": (1, 0), "bob": (2, 1), "alice_again": (1, 2),
              "alice_first": (1, 2), "alice_second": (1, 3),
              "ElasticRetiredBorrow": (3, 3), "ElasticDoubleClose": (1, 0), "ElasticStaleClose": (1, 0)}
    opcodes = {"alloc": "a", "borrow_reader": "b", "end_reader": "e", "write": "w",
               "release": "r", "copy_to_owned": "c", "reclaim": "d", "read": "v"}
    issued: list[list[int]] = []
    lines = []
    for step in spec["steps"]:
        kind = step["kind"]
        data = step.get("data", [])
        holder = loan = 0
        if kind == "alloc":
            grant = len(issued)
            issued.append(data)
        elif kind == "reclaim":
            ensure(step["slot_idx"] == 0, "unexpected slot in barrier history")
            grant = 0
        else:
            grant = handles[tuple(step["handle"])]
            if kind in ("borrow_reader", "end_reader"):
                holder, loan = labels[step["label"].removesuffix("_close")]
            elif kind == "read":
                data = issued[grant]
        ensure(len(data) <= 3 and all(type(v) is int and 0 <= v <= 255 for v in data), "invalid pool data")
        args = [grant, holder, loan, len(data), *data, *([0] * (3 - len(data)))]
        lines.append(opcodes[kind] + " " + " ".join(map(str, args)))
    return "\n".join(lines) + "\n"


def _compare(exe: Path, spec: holdfast_pool.Record, report: holdfast_pool.Record) -> tuple[int, ...]:
    run = subprocess.run([str(exe)], input=_commands(spec), capture_output=True, text=True, check=False, timeout=20)
    ensure(run.returncode == 0 and not run.stderr, f"{spec['name']}: {run.stderr}")
    layout, *rows = run.stdout.splitlines()
    sizes = tuple(map(int, layout.split()))
    total, pool, readers, arena = sizes
    ensure(arena == report["memory"]["pool_backing_bytes"] and total >= pool + readers + arena + 3,
           "host pool storage missing from layout")
    expected = ["ok"] * (len(spec["steps"]) - 1) + [_STATUS[report["refusal_reason"]]]
    ensure([row.split()[0] for row in rows] == expected, f"{spec['name']}: wrong native disposition")
    counters = [list(map(int, row.split()[1:])) for row in rows]
    ensure(counters[-1][4:7] == report["owned_bytes"], f"{spec['name']}: retained bytes differ")
    allocations = 0
    first_byte = None
    for step, status, row in zip(spec["steps"], expected, counters, strict=True):
        if status == "ok" and step["kind"] == "alloc":
            if allocations != 1:
                first_byte = step["data"][0]
            allocations += 1
        if status == "ok" and step["kind"] == "write":
            first_byte = step["data"][0]
        ensure(row[7] == first_byte, f"{spec['name']}: first backing byte differs")
    for key, values in (("peak_bytes", [max(row[i] for row in counters) for i in range(4)]),
                        ("final_bytes", counters[-1][:4])):
        ensure(dict(zip(_FIELDS, values, strict=True)) == report["memory"][key],
               f"{spec['name']}: wrong {key}")
    return sizes


def _native() -> None:
    root = TOOLS.parent
    directory = root / "components/pool"
    work = toolenv.environment(root, sys.platform).parent / "pool-reader-tests"
    work.mkdir(parents=True, exist_ok=True)
    trials = holdfast_pool._trials(holdfast_handoff_census.VERDICT_REVISION)
    compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise AssertionError("native reader tests require a C compiler")
    original = (directory / "src/pool_readers.c").read_text(encoding="utf-8")
    variants = [
        ("original", "", "", ""),
        ("wrong_holder", "loan->holder != holder", "loan->holder == holder", "reader check"),
        ("stale", "loan->serial != receipt->serial", "loan->serial < receipt->serial", "reader check"),
        ("write", "loan->slot == grant->slot", "loan->slot != grant->slot", "reader check"),
        ("barrier", "VOS_HOLDER_SAVED_CTX", "VOS_HOLDER_REG", "ElasticReaderBlocks: wrong native disposition"),
        ("omission", "return vos_pool_write(", "if (value == 13u) { return VOS_POOL_OK; }\n  return vos_pool_write(",
         "ElasticSecondDrain: first backing byte differs"),
    ]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        flags = [
            compiler, "-std=c17", "-O1", "-Wall", "-Wextra", "-Wstrict-prototypes", "-Werror", "-pedantic",
            "-DVOS_HOST_MODEL", "-DVOS_POOL_MAX_READERS=2", "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer", "-I", str(directory / "include"), "-I", str(root / "kernel/include"),
            "-I", str(root / "components/supervisor/include"),
        ]
        support = (directory / "test/test_pool_readers.c", directory / "src/elastic_pool.c",
                   root / "kernel/src/effects.c", root / "kernel/src/context.c",
                   root / "components/supervisor/src/supervisor.c", root / "components/supervisor/src/manifest.c")
        common = subprocess.run([*flags, "-c", *map(str, support)], cwd=tmp, text=True, capture_output=True,
                                timeout=90, check=False)
        ensure(common.returncode == 0, f"reader support failed to compile: {common.stderr}")
        objects = [str(Path(tmp) / path.with_suffix(".o").name) for path in support]
        for name, old, new, reason in variants:
            if old:
                ensure(original.count(old) == 1, f"stale native reader mutant {name}")
            source = Path(tmp) / f"{name}.c"
            source.write_text(original.replace(old, new), encoding="utf-8", newline="\n")
            exe = source.with_suffix("")
            built = subprocess.run([*flags, str(source), *objects, "-o", str(exe)], cwd=tmp,
                                   text=True, capture_output=True, timeout=90, check=False)
            ensure(built.returncode == 0, f"stillborn {name}: {built.stderr}")
            try:
                sizes = {_compare(exe, spec, report) for spec, report in trials}
            except AssertionError as error:
                if not reason or reason not in str(error):
                    raise
            else:
                ensure(not reason, f"reader mutant survived: {name}")
                ensure(len(sizes) == 1, "host layout changed across histories")
                layout = dict(zip(("client", "pool", "readers", "backing"), sizes.pop(), strict=True))
                (work / "host-layout.json").write_text(json.dumps(layout) + "\n", encoding="utf-8")


def cases() -> list[Case]:
    return [Case("reader authority, delayed barrier, reuse and byte accounting", _native, lane="guest")]
