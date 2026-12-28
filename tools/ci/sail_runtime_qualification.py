#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CI-only qualification of a pinned Sail runtime or an exact source patch.

The payload is source, never credentials. Before executing it, the route verifies
its digest, limits its paths, and retains the complete patch and source identities.
This instrument supplies focused runtime evidence, not model or proof acceptance.
"""

import base64
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path
from typing import Any, TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vos import sail_source
from vos.jsonutil import unique_object

BASE = "8857cacf492c71b537e879a862ab5b62ba4abf81"
CANDIDATE = "75116a2423ad5ea8eba121fb859ac672ac0722c5"
CODELOAD = "https://codeload.github.com/rems-project/sail/tar.gz/"
ARCHIVES = {
    BASE: "48f05a88ba93cc24a40c8f61da17dfa38c2214c8767006b064a0bac2c4e119db",
    CANDIDATE: "bc3404a85a97f1b89b50b0c2601ccadb797a54a171cd0f8da8c4f6349730b590",
}
REVISION = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PATHS = {"lib/rts.c", "lib/rts.h", "test/oneoff/rts_memory/test.c",
         "test/oneoff/rts_memory/test.sh"}
REPETITIONS = 7
FLAGS = ["-std=gnu11", "-O3", "-DNDEBUG", "-fno-lto"]
DUMP_SIZE = 2 * 1024 * 1024 + 19
DUMP_ITERATIONS = 8


class Sample(TypedDict):
    case: str
    bytes: int
    iterations: int
    seconds: float
    checksum: str


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    encoding="utf-8", newline="")


def extract(archive: Path, destination: Path) -> Path:
    destination.mkdir()
    with tarfile.open(archive) as source:
        source.extractall(destination, filter="data")
    entries = list(destination.iterdir())
    if len(entries) != 1 or not entries[0].is_dir():
        raise ValueError("source archive must have one root")
    return entries[0]


def parse_samples(stdout: str) -> list[Sample]:
    rows: list[Sample] = []
    for line in stdout.splitlines():
        row = json.loads(line, object_pairs_hook=unique_object)
        if (not isinstance(row, dict) or set(row) != {"case", "bytes", "iterations", "seconds", "checksum"}
                or not isinstance(row["case"], str) or not re.fullmatch(r"[A-Za-z0-9_]+", row["case"])
                or type(row["bytes"]) is not int or row["bytes"] <= 0
                or type(row["iterations"]) is not int or row["iterations"] <= 0
                or type(row["seconds"]) not in (int, float)
                or not math.isfinite(row["seconds"]) or row["seconds"] <= 0
                or not isinstance(row["checksum"], str)
                or not re.fullmatch(r"[0-9a-f]{16}", row["checksum"])):
            raise ValueError("malformed benchmark sample")
        rows.append(Sample(case=row["case"], bytes=row["bytes"], iterations=row["iterations"],
                           seconds=float(row["seconds"]), checksum=row["checksum"]))
    expected = {f"buffer_{operation}_{layout}_{size}"
                for operation in ("read", "write")
                for layout, sizes in (("sparse8", (1, 8, 16, 64, 4096, 1048576)),
                                      ("boundary", (64, 4096, 1048576)), ("head", (8, 4096)))
                for size in sizes}
    expected.update(f"fast_read_ram_{layout}_{size}" for layout in ("head", "sparse8")
                    for size in (1, 2, 4, 8))
    expected.add("load_raw_8MiB")
    if len(rows) != len(expected) or {row["case"] for row in rows} != expected:
        raise ValueError("benchmark case coverage differs")
    return rows


def dump_sample(stdout: str, output: Path) -> Sample:
    row = json.loads(stdout, object_pairs_hook=unique_object)
    if (not isinstance(row, dict) or set(row) != {"bytes", "iterations", "seconds"}
            or type(row["bytes"]) is not int or row["bytes"] != DUMP_SIZE
            or type(row["iterations"]) is not int or row["iterations"] != DUMP_ITERATIONS
            or type(row["seconds"]) not in (int, float)
            or not math.isfinite(row["seconds"]) or row["seconds"] <= 0):
        raise ValueError("malformed dump sample or different work")
    # The high block was never allocated. Check every byte, including each
    # partially written chunk, independently of either runtime's read API.
    pattern = bytes((i * 29 + 19) & 255 for i in range(256))
    expected = (pattern * 4096 + pattern[:37]).ljust(DUMP_SIZE, b"\x00")
    checksum = hashlib.sha256()
    with output.open("rb") as stream:
        for iteration in range(DUMP_ITERATIONS):
            actual = stream.read(DUMP_SIZE)
            if actual != expected:
                raise ValueError(f"dump bytes differ at iteration {iteration}")
            checksum.update(actual)
        if stream.read(1):
            raise ValueError("excess dump bytes")
    return Sample(case="emulator_dump_sparse", bytes=DUMP_SIZE, iterations=DUMP_ITERATIONS,
                  seconds=float(row["seconds"]), checksum=checksum.hexdigest())


def reader_symbols(symbols: str) -> list[str]:
    return sorted(re.findall(r"\bU (read_mem(?:_bytes)?)$", symbols, re.MULTILINE))


def check_reader(symbols: str, *, bulk: bool) -> None:
    expected = "read_mem_bytes" if bulk else "read_mem"
    references = reader_symbols(symbols)
    if references != [expected]:
        raise ValueError(f"dump consumer must use only {expected}, found {references}")


def milliseconds(value: dict[str, float]) -> str:
    return f"{value['median_seconds'] * 1000:.3f} ({value['min_seconds'] * 1000:.3f}–{value['max_seconds'] * 1000:.3f})"


class Campaign:
    def __init__(self, root: Path, checkout: Path) -> None:
        if not root.is_absolute() or root.exists():
            raise ValueError("qualification requires a fresh absolute runner temp directory")
        root.mkdir()
        self.root, self.checkout = root, checkout
        self.locked = sail_source.load(checkout)
        self.upload = root / "upload"
        self.upload.mkdir()
        self.environment = os.environ.copy()
        # The candidate code needs no GitHub credentials or raw dispatch payload.
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "CANDIDATE_PATCH_GZIP_BASE64"):
            self.environment.pop(key, None)
        self.report: dict[str, Any] = {
            "schema": "verifiedos-sail-runtime-qualification/2", "status": "pending",
            "verifiedos_revision": os.environ["TESTED_REVISION"], "sail_base": BASE,
            "dump_base": self.locked, "archives": {},
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "compiler_flags": FLAGS, "repetitions": REPETITIONS,
            "platform": platform.platform(), "machine": platform.machine(), "commands": [],
            "method": "one discarded warmup; paired alternating process order; median, min, max; validation outside timers",
            "scope": "upstream runtime microbenchmarks and the emulator dump helper only",
        }
        self.save()

    def save(self) -> None:
        write(self.upload / "results.json", self.report)

    def run(self, name: str, argv: list[str], cwd: Path, *,
            environment: dict[str, str] | None = None, timeout: int = 90) -> str:
        start = time.monotonic()
        result = subprocess.run(argv, cwd=cwd, env=environment or self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout, check=False)
        (self.upload / (name + ".stdout.log")).write_text(result.stdout, encoding="utf-8", newline="")
        (self.upload / (name + ".stderr.log")).write_text(result.stderr, encoding="utf-8", newline="")
        self.report["commands"].append({"name": name, "argv": argv, "cwd": str(cwd),
            "exit_code": result.returncode, "wall_seconds": time.monotonic() - start})
        self.save()
        if result.returncode:
            raise RuntimeError(f"{name} failed ({result.returncode}): {result.stderr[-4000:]}")
        return result.stdout

    def archive(self, label: str, revision: str) -> Path:
        if revision == self.locked["revision"]:
            expected, url = self.locked["sha256"], self.locked["url"]
            archive = self.upload / f"sail-{label}.tbz"
        else:
            expected = ARCHIVES[revision]
            archive = self.upload / f"sail-{label}.tar.gz"
            url = CODELOAD + revision
        # Both the shared release pin and the codeload prefix require HTTPS.
        # Authenticate the compressed bytes before tarfile sees them.
        with urllib.request.urlopen(url, timeout=120) as response, archive.open("wb") as stream:  # noqa: S310
            shutil.copyfileobj(response, stream)
        actual = digest(archive)
        self.report["archives"][label] = {"url": url, "revision": revision, "sha256": actual}
        if actual != expected:
            raise ValueError(f"{label} archive SHA-256 differs")
        source = extract(archive, self.root / label)
        if label == "locked" and source.name != self.locked["directory"]:
            raise ValueError("unexpected locked release directory")
        return source

    def patched(self, baseline: Path, encoded: str, expected: str) -> Path:
        if len(encoded) > 60000:
            raise ValueError("compressed patch exceeds dispatch budget")
        compressed = base64.b64decode(encoded, validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            patch = stream.read(1024 * 1024 + 1)
        if len(patch) > 1024 * 1024 or hashlib.sha256(patch).hexdigest() != expected:
            raise ValueError("candidate patch length or SHA-256 differs")
        patch_path = self.upload / "candidate.patch"
        patch_path.write_bytes(patch)
        modified = self.root / "candidate"
        shutil.copytree(baseline, modified, symlinks=True)
        numstat = self.run("patch-paths", ["git", "apply", "--numstat", str(patch_path)], modified)
        paths = {line.split("\t")[2] for line in numstat.splitlines()}
        if paths != PATHS or any(line.startswith("-\t") for line in numstat.splitlines()):
            raise ValueError("patch must change only runtime implementation, header and focused tests")
        self.run("patch-check", ["git", "apply", "--check", "--whitespace=error-all", str(patch_path)], modified)
        self.run("patch-apply", ["git", "apply", str(patch_path)], modified)
        return modified

    def sources(self) -> tuple[Path, Path, Path]:
        expected = os.environ.get("CANDIDATE_PATCH_SHA256", "")
        candidate = os.environ.get("CANDIDATE_REVISION", "")
        encoded = os.environ.get("CANDIDATE_PATCH_GZIP_BASE64", "")
        if candidate or expected or encoded:
            if not (REVISION.fullmatch(candidate) and SHA256.fullmatch(expected) and encoded):
                raise ValueError("patch mode requires full commit, patch SHA-256 and compressed diff")
            self.report.update(source_mode="patch", candidate_revision=candidate, patch_sha256=expected)
        else:
            self.report.update(source_mode="pinned", candidate_revision=CANDIDATE)
        baseline = self.archive("base", BASE)
        modified = (self.patched(baseline, encoded, expected) if encoded
                    else self.archive("candidate", CANDIDATE))
        locked = self.archive("locked", self.locked["revision"])
        self.report["source_files"] = {
            name: {"base": digest(baseline / name) if (baseline / name).is_file() else None,
                   "candidate": digest(modified / name),
                   "locked": digest(locked / name) if (locked / name).is_file() else None}
            for name in sorted(PATHS)}
        self.save()
        return baseline, modified, locked

    def qualify(self, candidate: Path) -> None:
        for label, cc, cxx, flags in (
                ("gcc", "gcc", "g++", "-O2"),
                ("clang", "clang", "clang++", "-O2"),
                ("sanitizers", "clang", "clang++", "-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined")):
            environment = dict(self.environment, CC=cc, CXX=cxx, CFLAGS=flags,
                               CXXFLAGS=flags, LDFLAGS=flags,
                               ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
                               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
            self.run("regression-" + label, ["bash", "test/oneoff/rts_memory/test.sh"],
                     candidate, environment=environment)

    def build_dump(self, label: str, runtime: Path, *, bulk: bool) -> Path:
        build = self.root / f"dump-{label}"
        source = self.checkout / "tools/ci/sail-dump"
        self.run(f"configure-dump-{label}", [
            "cmake", "-S", str(source), "-B", str(build), "-G", "Unix Makefiles",
            "-Dsail_dir=" + str(runtime), "-DVOS_BULK_RUNTIME=" + (str(runtime) if bulk else ""),
            "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_C_COMPILER=gcc", "-DCMAKE_CXX_COMPILER=g++",
            "-DCMAKE_C_FLAGS=-fno-lto", "-DCMAKE_CXX_FLAGS=-fno-lto", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        ], self.root)
        self.run(f"build-dump-{label}", ["cmake", "--build", str(build), "--verbose"], self.root)
        shutil.copyfile(build / "compile_commands.json", self.upload / f"dump-{label}-commands.json")
        for unit in ("memory_dump", "benchmark"):
            # Inspect the unlinked consumer objects. Presence of a symbol in
            # the runtime alone cannot tell which reader the dump called.
            obj, = build.rglob(f"{unit}.cpp.o")
            symbols = self.run(f"reader-{unit}-{label}", ["nm", "-u", str(obj)], build)
            check_reader(symbols, bulk=bulk)
        control, measure = build / "dump_control", build / "dump_measure"
        self.report.setdefault("dump_binaries", {})[label] = {
            "bulk": bulk, "control_sha256": digest(control), "measurement_sha256": digest(measure)}
        if self.run(f"control-dump-{label}", [str(control)], build).strip() != "memory dump: OK":
            raise ValueError(f"dump control did not complete for {label}")
        return measure

    def benchmark(self, baseline: Path, candidate: Path, locked: Path) -> None:
        source = self.checkout / "tools/ci/sail_runtime_benchmark.c"
        shutil.copyfile(source, self.upload / source.name)
        self.report["benchmark_sha256"] = digest(source)
        self.report["dump_sources"] = {name: digest(self.checkout / name) for name in (
            "tools/ci/sail-dump/CMakeLists.txt", "tools/ci/sail-dump/benchmark.cpp",
            "model/sail_runtime/CMakeLists.txt", "model/c_emulator/memory_dump.h",
            "model/test/unit_tests/memory_dump.cpp")}
        self.run("compiler", ["gcc", "--version"], self.root)
        self.run("compiler-cxx", ["g++", "--version"], self.root)
        self.run("cpu", ["lscpu"], self.root)
        self.run("kernel", ["uname", "-a"], self.root)
        self.run("packages", ["dpkg-query", "-W", "gcc", "g++", "clang", "libgmp-dev",
                              "binutils", "cmake", "make"], self.root)
        dumps = {"before": self.build_dump("before", locked, bulk=False),
                 "after": self.build_dump("after", candidate, bulk=True)}
        binaries: dict[str, Path] = {}
        for label, tree in (("before", baseline), ("after", candidate)):
            binary = self.root / (label + "-benchmark")
            arguments = ["gcc", *FLAGS, "-I" + str(tree / "lib")]
            if label == "after":
                arguments.append("-DSAIL_BUFFER_API")
            arguments.extend([str(source), *(str(tree / "lib" / name) for name in
                ("rts.c", "sail.c", "sail_failure.c", "elf.c")), "-lgmp", "-o", str(binary)])
            self.run("build-" + label, arguments, self.root)
            binaries[label] = binary
        image = self.root / "image.bin"
        image.write_bytes(bytes((i * 29 + (i >> 8) * 7 + 19) & 255
                               for i in range(8 * 1048576)))
        self.report["image_sha256"] = digest(image)
        collected: dict[str, list[list[Sample]]] = {"before": [], "after": []}
        oracle: list[tuple[str, int, int, str]] | None = None
        for repetition in range(-1, REPETITIONS):
            order = ("before", "after") if repetition % 2 else ("after", "before")
            for label in order:
                phase = "warmup" if repetition < 0 else str(repetition + 1)
                rows = parse_samples(self.run(f"benchmark-{phase}-{label}",
                    [str(binaries[label]), str(image)], self.root))
                output = self.root / f"dump-{phase}-{label}.bin"
                timing = self.run(f"dump-{phase}-{label}", [str(dumps[label]), str(output)], self.root)
                rows.append(dump_sample(timing, output))
                output.unlink()
                identity = [(row["case"], row["bytes"], row["iterations"], row["checksum"]) for row in rows]
                if oracle is None:
                    oracle = identity
                elif identity != oracle:
                    raise ValueError("before/after workloads or independently validated checksums differ")
                if repetition >= 0:
                    collected[label].append(rows)
                self.report["samples"] = collected
                self.save()
        comparisons: list[dict[str, Any]] = []
        for index, sample in enumerate(collected["before"][0]):
            row: dict[str, Any] = {"case": sample["case"], "bytes": sample["bytes"],
                                   "iterations": sample["iterations"]}
            for label in ("before", "after"):
                values = [repeat[index]["seconds"] for repeat in collected[label]]
                row[label] = {"median_seconds": statistics.median(values),
                              "min_seconds": min(values), "max_seconds": max(values)}
            row["speedup"] = row["before"]["median_seconds"] / row["after"]["median_seconds"]
            comparisons.append(row)
        self.report["comparisons"] = comparisons
        source_hash = self.report.get("patch_sha256") or ARCHIVES[CANDIDATE]
        summary = ["## Sail runtime qualification", "",
            f"Candidate `{self.report['candidate_revision']}` ({self.report['source_mode']}, SHA-256 `{source_hash}`).", "",
            "GCC and Clang C/C++ regressions, ASan/UBSan and both dump controls passed. Seven paired repetitions alternate process order after one discarded warmup.", "",
            f"Runtime rows start from `{BASE}`. Buffer rows compare byte loops with the new API. The other runtime rows cover scalar reads and warm image loading.", "",
            f"The emulator dump row starts from Sail {self.locked['version']} (`{self.locked['revision']}`). It includes writes and flushes. Each output matched the independent byte pattern and sparse zeros through the last partial chunk. Setup and result checks are outside all timers. Ratios apply only to these operations.", "",
            "| Case | Before median (min–max), ms | After median (min–max), ms | Ratio |",
            "| --- | ---: | ---: | ---: |"]
        summary.extend(f"| `{row['case']}` | {milliseconds(row['before'])} | {milliseconds(row['after'])} | {row['speedup']:.2f}x |"
                       for row in comparisons)
        summary.append("\nThe artifact retains samples, commands, compiler/CPU identity, source archives, harness identities and any patch.\n")
        rendered = "\n".join(summary)
        (self.upload / "summary.md").write_text(rendered, encoding="utf-8", newline="")
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8", newline="") as stream:
            stream.write(rendered)


def main() -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("runtime qualification and all benchmarks run only on GitHub Actions main")
    checkout = Path(__file__).resolve().parents[2]
    revision = os.environ["TESTED_REVISION"]
    if REVISION.fullmatch(revision) is None:
        raise ValueError("tested revision must be a full lowercase SHA")
    actual = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise ValueError("checkout differs from guarded revision")
    subprocess.run(["git", "-C", str(checkout), "merge-base", "--is-ancestor", revision,
                    os.environ["GITHUB_SHA"]], check=True)
    campaign = Campaign(Path(os.environ["RUNNER_TEMP"]) / "sail-runtime-qualification", checkout)
    try:
        baseline, candidate, locked = campaign.sources()
        campaign.qualify(candidate)
        campaign.benchmark(baseline, candidate, locked)
        campaign.report["status"] = "passed"
    except Exception as error:
        campaign.report["status"] = "failed"
        campaign.report["error"] = str(error)
        raise
    finally:
        campaign.save()


if __name__ == "__main__":
    main()
