# SPDX-License-Identifier: Apache-2.0
"""Compare complete retained census replays on GitHub Actions, without native generation.

Missing native control evidence is recorded explicitly. A support-only diagnostic
never becomes complete performance acceptance or Q35q qualification.
"""

import argparse
import gc
import gzip
import hashlib
import json
import os
import platform
import runpy
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Protocol, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci import paired_benchmark
from vos.jsonutil import unique_object

_CONTROLS = ["CensusControls", "SailStdpp.TypeCasts", "SailStdpp.State_monad"]


class SchemaReader(Protocol):
    def __call__(self, value: object, *, schema: dict[str, Any] | None = None) -> dict[str, Any]: ...


class CensusReader(Protocol):
    def __call__(self, metadata: object, searches: dict[str, str], readings: dict[str, str], *,
                 expected_modules: list[str]) -> dict[str, dict[str, Any]]: ...


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path: Path, value: object) -> None:
    paired_benchmark.write_json_atomic(path, value, ensure_ascii=False)


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    return unique_object(pairs, duplicate_error=lambda key: ValueError("duplicate native JSON key: " + key))


def relative(root: Path, name: str) -> Path:
    path = (root / name).resolve()
    if Path(name).is_absolute() or not path.is_relative_to(root.resolve()):
        raise ValueError("retained input path escapes its owner")
    return path


def prepare_dataset(root: Path, specification: dict[str, str], roots: list[str], scratch: Path) -> dict[str, Any]:
    """Authenticate retained bytes and expand the raw file without loading its graph."""
    if set(specification) != {"manifest", "raw", "provider", "readings"}:
        raise ValueError("unexpected census input descriptor members")
    manifest_path = relative(root, specification["manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    hashes: dict[str, str] = {specification["manifest"]: digest(manifest_path)}

    def row(name: str) -> tuple[Path, dict[str, Any]]:
        record = manifest["files"][name]
        path = relative(manifest_path.parent, record["path"])
        encoding = record["encoding"]
        if encoding not in {"identity", "gzip"}:
            raise ValueError("unsupported retained input encoding")
        expected = record["stored_sha256"] if encoding == "gzip" else record["sha256"]
        expected_bytes = record["stored_bytes"] if encoding == "gzip" else record["bytes"]
        if path.stat().st_size != expected_bytes or digest(path) != expected:
            raise ValueError("retained input identity differs: " + name)
        hashes[path.relative_to(root).as_posix()] = expected
        return path, record

    def text(name: str) -> str:
        path, record = row(name)
        if record["encoding"] != "identity":
            raise ValueError("text provenance must retain its original identity encoding")
        return path.read_text(encoding="utf-8")

    source, record = row(specification["raw"])
    raw = scratch / "native-census.json"
    native_hash = hashlib.blake2b(digest_size=32)
    with (gzip.open(source, "rb") if record["encoding"] == "gzip" else source.open("rb")) as stream, raw.open("xb") as output:
        while block := stream.read(1024 * 1024):
            native_hash.update(block)
            output.write(block)
    if raw.stat().st_size != record["bytes"] or digest(raw) != record["sha256"]:
        raise ValueError("complete retained raw input differs after expansion")
    provider = specification["provider"]
    provenance = json.loads(text(provider + "/receipt.json"))
    # The provider's receipt and exact envelope remain provenance, never a new
    # claim that the old qualification or a current native/kernel run passed.
    envelope = json.loads(text(provider + "/native-query.stdout.log"), object_pairs_hook=unique)
    if (set(envelope) != {"schema", "census_schema", "path", "bytes", "blake2b_256"}
            or envelope["schema"] != "verifiedos-native-census-output/1"
            or envelope["census_schema"] != "verifiedos-sail-support-census/1"
            or envelope["bytes"] != record["bytes"] or envelope["blake2b_256"] != native_hash.hexdigest()
            or envelope != provenance["native_output_validation"]["envelope"]
            or any(type(provenance.get(key)) is not int or provenance[key] != 0 for key in ("exit", "native_exit"))
            or provenance.get("query_completed") is not True or provenance.get("metadata_validated") is not True
            or text(provider + "/native-query.stderr.log")):
        raise ValueError("native retained envelope or diagnostics differ")
    if provenance.get("search_targets") != roots:
        raise ValueError("native Search population differs from the complete requested roots")
    searches: dict[str, str] = {}
    for index, target in enumerate(roots):
        prefix = provider + f"/native-search-{index:02d}"
        if text(prefix + ".stderr.log"):
            raise ValueError("retained Search has diagnostics")
        searches[target] = text(prefix + ".stdout.log")
        text(provider + f"/Search{index:02d}.v")
    readings: dict[str, str] = {}
    directory = specification["readings"]
    targets = json.loads(text(directory + "/reading-targets.json"))
    reading_receipt = json.loads(text(directory + "/receipt.json"))
    commands = reading_receipt["commands"]
    if len(commands) != len(targets):
        raise ValueError("retained reading command population differs")
    for index, (kind, target) in enumerate(targets):
        prefix = directory + f"/Reading{index:03d}"
        command = commands[index]
        text(prefix + ".v")
        if (command["kind"] != kind or command["target"] != target or command["exit"] != 0
                or command["source_sha256_after"] != manifest["files"][prefix + ".v"]["sha256"]
                or text(prefix + ".stderr.log")):
            raise ValueError("retained native reading provenance differs")
        key = kind + ":" + target
        if key in readings:
            raise ValueError("duplicate retained reading target")
        readings[key] = text(prefix + ".stdout.log")
    return {"raw": str(raw), "raw_sha256": record["sha256"], "raw_bytes": record["bytes"],
            "roots": roots, "searches": searches, "readings": readings, "input_hashes": hashes}


peak_rss = paired_benchmark.peak_rss_kib


def value_digest(value: object) -> str:
    """Hash complete decisions incrementally instead of allocating their JSON text."""
    result = hashlib.sha256()
    for fragment in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(value):
        result.update(fragment.encode("utf-8"))
    return result.hexdigest()


def worker(tools: Path, prepared: Path, output: Path) -> int:
    started = time.perf_counter()
    write(output, {"status": "running", "phase": "load-tools", "peak_rss_kib": peak_rss()})
    sys.path.insert(0, str(tools))
    module = tools / "rocq-census/census.py"
    adapter = runpy.run_path(str(module))
    namespace = adapter["census"].__globals__
    schema_reader = cast(SchemaReader, namespace["validate_schema"])
    replay = cast(CensusReader, namespace["census"])
    inputs = json.loads(prepared.read_text(encoding="utf-8"))
    report: dict[str, Any] = {"status": "running", "phase": "start", "units": [], "decisions": {},
                              "prepared_sha256": digest(prepared), "peak_rss_kib": peak_rss(), "workers": 1}

    def checkpoint(phase: str) -> None:
        report.update(phase=phase, wall_seconds=time.perf_counter() - started, peak_rss_kib=peak_rss())
        write(output, report)
        print(phase, flush=True)

    def timed_schema(value: object, *, schema: dict[str, Any] | None = None) -> dict[str, Any]:
        begin = time.perf_counter()
        try:
            return schema_reader(value, schema=schema)
        finally:
            report["units"].append({"kind": "schema", "seconds": time.perf_counter() - begin})

    def timed_census(metadata: object, searches: dict[str, str], readings: dict[str, str], *,
                     expected_modules: list[str]) -> dict[str, dict[str, Any]]:
        checkpoint("census-" + str(sum(unit["kind"] == "census" for unit in report["units"]) + 1))
        begin = time.perf_counter()
        try:
            return replay(metadata, searches, readings, expected_modules=expected_modules)
        finally:
            report["units"].append({"kind": "census", "seconds": time.perf_counter() - begin})
            checkpoint("census-completed")

    namespace.update(validate_schema=timed_schema, census=timed_census)
    try:
        for name in ("support", "controls"):
            dataset = inputs.get(name)
            if dataset is None:
                continue
            checkpoint(name + "-parse")
            raw = Path(dataset["raw"])
            require(digest(raw) == dataset["raw_sha256"], "raw evidence changed before replay")
            begin = time.perf_counter()
            with raw.open(encoding="utf-8") as stream:
                metadata = json.load(stream, object_pairs_hook=unique)
            report["units"].append({"kind": "parse", "dataset": name, "seconds": time.perf_counter() - begin})
            if name == "support":
                result = timed_census(metadata, dataset["searches"], dataset["readings"], expected_modules=dataset["roots"])
            else:
                result = adapter["qualify_controls"](metadata, dataset["searches"], dataset["readings"])
                require(len(result["refusals"]) == 12 and len(result["positive"]) == 8,
                        "incomplete independent native control population")
            report["decisions"][name] = value_digest(result)
            del result, metadata
            gc.collect()
            require(digest(raw) == dataset["raw_sha256"], "raw evidence changed during replay")
            checkpoint(name + "-finished")
        require(digest(prepared) == report["prepared_sha256"], "prepared inputs changed during replay")
        expected_calls = 14 if inputs.get("controls") else 1
        require(all(sum(unit["kind"] == kind for unit in report["units"]) == expected_calls for kind in ("census", "schema")),
                "each complete independent census must retain its full schema validation")
        report["status"] = "complete" if inputs.get("controls") else "support-only-diagnostic"
    except BaseException as error:
        report.update(status="refused", refusal={"type": type(error).__name__, "message": str(error)})
        checkpoint("refused")
        return 1
    checkpoint("finished")
    return 0


def worker_args(tools: Path, prepared: Path, sample: Path) -> list[str]:
    return [str(Path(__file__).resolve()), "--worker-tools", str(tools),
            "--prepared", str(prepared), "--output", str(sample)]


def profile_candidate(tools: Path, prepared: Path, output: Path, timeout: int) -> dict[str, Any]:
    """Sample one authenticated candidate replay without adding any paired observations."""
    stacks = output.with_suffix(".stacks")
    sample = output.with_name(output.stem + "-worker.json")
    require(not stacks.exists() and not sample.exists(), "profile outputs must be fresh")
    identity = digest(prepared)
    command = [sys.executable, "-m", "profiling.sampling", "run", "--subprocesses",
               "--collapsed", "-o", str(stacks), *worker_args(tools, prepared, sample)]
    result = subprocess.run(command, check=False, timeout=timeout)
    require(result.returncode == 0 and stacks.stat().st_size > 0, "census sampling failed or yielded no stacks")
    # A profiler exit alone cannot establish that the worker completed.
    checkpoint = json.loads(sample.read_text(encoding="utf-8"), object_pairs_hook=unique)
    require(checkpoint["status"] == "complete" and checkpoint["phase"] == "finished"
            and checkpoint["prepared_sha256"] == identity == digest(prepared)
            and checkpoint["decisions"].keys() == {"support", "controls"},
            "sampled replay did not complete both bound datasets")
    return {"command": command, "stacks_sha256": digest(stacks), "worker_sha256": digest(sample)}


def run_pairs(root: Path, base: str, prepared: Path, output: Path, timeout: int, report: dict[str, Any]) -> None:
    baseline_tools = paired_benchmark.extract_baseline_tools(root, base, prepared.parent)
    reference: object = None
    for repetition in range(2):
        for variant in paired_benchmark.paired_order(repetition):
            tools = baseline_tools if variant == "baseline" else root / "tools"
            sample = output.with_name(output.stem + f"-{variant}-{repetition + 1}.json")
            report.update(status="running", active={"variant": variant, "repetition": repetition + 1, "checkpoint": str(sample)})
            write(output, report)
            begin = time.perf_counter()
            command = [sys.executable, *worker_args(tools, prepared, sample)]
            result = subprocess.run(command, check=False, timeout=timeout)
            measurement = json.loads(sample.read_text(encoding="utf-8"))
            measurement["process_seconds"] = time.perf_counter() - begin
            report["samples"][variant].append(measurement)
            require(not result.returncode and measurement["status"] != "refused",
                    "complete replay refused; retain child checkpoint and diagnostic")
            if reference is None:
                reference = measurement["decisions"]
            require(reference == measurement["decisions"],
                    "baseline/candidate complete decisions or ordered diagnostics differ")
            write(output, report)


def compare(root: Path, base: str, descriptor: Path, output: Path, timeout: int, *, profile: bool = False) -> int:
    revision = paired_benchmark.validate_base(
        root, base, same_error="performance base must properly precede the tested revision",
    )
    paired_benchmark.require_clean_checkout(root, "census comparison requires a clean indexed checkout")
    selection = descriptor.read_bytes()
    specification = json.loads(selection.decode("utf-8"), object_pairs_hook=unique)
    if (specification.get("schema") != "verifiedos-census-benchmark-inputs/1" or not specification.get("support")
            or "controls" not in specification or specification.keys() - {"schema", "support", "controls", "unavailable"}):
        raise ValueError("unsupported census comparison input descriptor")
    recipe = json.loads((root / "tools/opam/sail-support-qualification.json").read_text(encoding="utf-8"))
    report: dict[str, Any] = {"status": "preparing", "scope": "retained Python replay only; no native, assumption or kernel qualification",
                              "candidate_revision": revision, "workers": 1, "python": sys.version, "platform": platform.platform(),
                              "descriptor_sha256": hashlib.sha256(selection).hexdigest(), "unavailable": specification.get("unavailable")}
    if profile:
        report.update(scope="candidate sampling only, no performance or qualification verdict", repetitions=1)
    else:
        report.update(baseline_revision=base, repetitions=2, samples={"baseline": [], "candidate": []})
    write(output, report)
    complete = False
    try:
        if profile:
            require(bool(specification["controls"]), "sampling requires complete retained census controls")
        with tempfile.TemporaryDirectory(prefix="vos-census-comparison-") as temporary:
            scratch = Path(temporary)
            datasets: dict[str, Any] = {}
            for name, roots in (("support", ["CensusControls", *("SailStdpp." + name for name in recipe["support_modules"])]),
                                ("controls", _CONTROLS)):
                if specification.get(name) is not None:
                    directory = scratch / name
                    directory.mkdir()
                    datasets[name] = prepare_dataset(root, specification[name], roots, directory)
            report["input_hashes"] = {name: dataset["input_hashes"] for name, dataset in datasets.items()}
            report["temporary_raw_bytes"] = sum(dataset["raw_bytes"] for dataset in datasets.values())
            prepared = scratch / "inputs.json"
            write(prepared, datasets)
            if profile:
                report.update(status="sampling")
                write(output, report)
                report["profile"] = profile_candidate(root / "tools", prepared, output, timeout)
            else:
                run_pairs(root, base, prepared, output, timeout, report)
            for dataset in datasets.values():
                for name, expected in dataset["input_hashes"].items():
                    require(digest(root / name) == expected, "retained indexed inputs changed during comparison")
            require(digest(descriptor) == report["descriptor_sha256"], "input selection changed during comparison")
            paired_benchmark.verify_unchanged_checkout(
                root, revision,
                revision_message="indexed source revision changed during comparison",
                dirty_message="indexed source revision changed during comparison",
            )
            complete = bool(datasets.get("controls"))
            if profile:
                report["status"] = "profiled"
            else:
                report.update(status="complete" if complete else "incomplete-control-evidence",
                              decisions_identical=True, median_seconds={variant: statistics.median(
                                  row["process_seconds"] for row in values) for variant, values in report["samples"].items()})
    except BaseException as error:
        report.update(status="refused", refusal={"type": type(error).__name__, "message": str(error)})
        write(output, report)
        return 1
    report.pop("active", None)
    write(output, report)
    return 0 if complete else 1


def main() -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, description=__doc__)
    parser.add_argument("--base")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=4200)
    parser.add_argument("--profile", action="store_true", help="sample only the candidate with complete retained controls")
    parser.add_argument("--worker-tools", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--prepared", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("native census comparisons run only on GitHub Actions")
    if args.worker_tools is not None and args.prepared is not None:
        if args.profile:
            parser.error("sampling requires the controller to verify retained inputs")
        return worker(args.worker_tools.resolve(), args.prepared.resolve(), args.output.resolve())
    if args.base is None or args.timeout <= 0:
        parser.error("--base and a positive timeout are required")
    root = args.root.resolve()
    return compare(root, args.base, args.inputs or root / "tools/ci/census-benchmark-inputs.json",
                   args.output.resolve(), args.timeout, profile=args.profile)


if __name__ == "__main__":
    raise SystemExit(main())
