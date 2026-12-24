# SPDX-License-Identifier: Apache-2.0
"""Encode and certify optional off-device memory plans with pinned LRAT tools."""

import argparse
import json
import math
import shutil
import subprocess
from dataclasses import asdict
from functools import partial
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from arenaplan import certificates
from arenaplan import core as planner
from arenaplan.certificates import CertificateError

from vos import arenaplan_pin, env
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest, digest_bytes

MANIFEST = "tools/memory-planner/certificates.json"
HARNESS = f"{arenaplan_pin.package(find_root())}/native/certificates/checker_main.cpp"


def _json(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def workspace(root: Path) -> Path:
    result = (env.lane_root(env.lane_of(root)) / "memory-certificates").resolve()
    if not result.is_relative_to(Path("/root/build")) or result.is_relative_to(root.resolve()):
        raise CertificateError("external checker outputs require this lane's native /root/build directory")
    return result


def _run(command: list[str], cwd: Path, log: str, *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                            check=False, timeout=timeout)
    (cwd / log).write_text(result.stdout + result.stderr, encoding="utf-8", newline="")
    if result.returncode:
        raise CertificateError(f"command failed with {result.returncode}: {command[0]}; "
                               f"{result.stderr[-2000:]}; see {cwd / log}")
    return result


def setup(root: Path) -> dict[str, Any]:
    """Fetch pinned MIT-licensed upstreams into this lane and compile native tools."""
    root = root.resolve()
    output = workspace(root)
    output.mkdir(parents=True, exist_ok=True)
    raw = (root / MANIFEST).read_bytes()
    manifest = json.loads(raw)
    checker = manifest["checker"]
    checker_dir = output / "lrat_isa"
    for entry in checker["files"]:
        relative = Path(entry["path"])
        target = (checker_dir / relative).resolve()
        if relative.is_absolute() or not target.is_relative_to(checker_dir):
            raise CertificateError("upstream checker path escapes owned output")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_file() and digest(target) == entry["sha256"]:
            continue
        address = f"https://raw.githubusercontent.com/lammich/lrat_isa/{checker['commit']}/{relative.as_posix()}"
        with urlopen(address, timeout=30) as response:
            data = response.read(1024 * 1024)
        if digest_bytes(data) != entry["sha256"]:
            raise CertificateError(f"upstream checker hash mismatch: {relative}")
        target.write_bytes(data)
    clang = shutil.which("clang++")
    if clang is None:
        raise CertificateError("clang++ is required to compile the verified LLVM checker")
    code = checker_dir / "code"
    harness = root / HARNESS
    _run([clang, "-std=c++20", "-O2", "-I", str(code), str(harness),
          "lib_isabelle_llvm.cpp", "lrat_isa_export.ll", "-o", "lrat_isa"], code, "build.log")
    producer = manifest["producer"]
    producer_dir = output / "cadical"
    if not producer_dir.exists():
        producer_dir.mkdir()
        _run(["git", "init", "--quiet"], producer_dir, "init.log")
        _run(["git", "remote", "add", "origin", producer["repository"]], producer_dir, "remote.log")
        _run(["git", "fetch", "--depth", "1", "origin", producer["commit"]], producer_dir, "fetch.log")
        _run(["git", "checkout", "--detach", "FETCH_HEAD"], producer_dir, "checkout.log")
    head = _run(["git", "rev-parse", "HEAD"], producer_dir, "head.log").stdout.strip()
    if head != producer["commit"] or digest(producer_dir / "LICENSE") != producer["license_sha256"]:
        raise CertificateError("producer checkout or license does not match reviewed pin")
    _run(["git", "diff", "--exit-code", "HEAD", "--"], producer_dir, "source-check.log")
    _run(["./configure"], producer_dir, "configure.log")
    _run(["make", "-j2"], producer_dir, "build.log", timeout=180)
    executables = {"checker": code / "lrat_isa", "producer": producer_dir / "build/cadical"}
    result = {"manifest_sha256": digest_bytes(raw),
              "pins": {"checker": checker["commit"], "producer": producer["commit"]},
              "executables": {key: {"path": str(path), "sha256": digest(path)}
                              for key, path in executables.items()},
              "compiler": {"path": clang, "sha256": digest(Path(clang).resolve())},
              "harness_sha256": digest(harness),
              "checker_endpoint": checker["proof_endpoint"]}
    (output / "toolchain.json").write_bytes(_json(result))
    return result


def _tools(root: Path) -> dict[str, Any]:
    """Check all immutable checker inputs and recorded binaries again at every use."""
    output = workspace(root)
    raw = (root / MANIFEST).read_bytes()
    manifest = json.loads(raw)
    receipt = json.loads((output / "toolchain.json").read_text(encoding="utf-8"))
    if receipt["manifest_sha256"] != digest_bytes(raw):
        raise CertificateError("toolchain manifest changed; run setup")
    if receipt["checker_endpoint"] != manifest["checker"]["proof_endpoint"]:
        raise CertificateError("checker endpoint differs from the reviewed manifest")
    if receipt["harness_sha256"] != digest(root / HARNESS):
        raise CertificateError("checker I/O harness changed; run setup")
    for entry in manifest["checker"]["files"]:
        path = output / "lrat_isa" / entry["path"]
        if digest(path) != entry["sha256"]:
            raise CertificateError(f"pinned checker source changed: {entry['path']}")
    expected = {"checker": output / "lrat_isa/code/lrat_isa",
                "producer": output / "cadical/build/cadical"}
    for role, path in expected.items():
        item = receipt["executables"][role]
        if item["path"] != str(path) or item["sha256"] != digest(path):
            raise CertificateError(f"{role} executable differs from checked build receipt")
        if receipt["pins"][role] != manifest[role]["commit"]:
            raise CertificateError(f"{role} pin changed")
    return receipt


def _backend(root: Path) -> certificates.Backend:
    root = root.resolve()
    return certificates.Backend(
        workspace=lambda: workspace(root), tools=lambda: _tools(root),
        source_identity=lambda: arenaplan_pin.source_identity(
            root, "tools/vos/cli/memory_planner_certificates.py", MANIFEST),
        assumptions=("Authored I/O, native compiler retargeting and runtime preserve upstream LLVM semantics.",
                     "R-05-011b/R-15-094: this evidence grounds no refinement or admitted verdict."))


def demo(root: Path) -> dict[str, Any]:
    """Exercise real producer/checker, invalid LRAT, and a feasible smaller layout."""
    instance = planner.parse_instance({"name": "three-conflicting-two-byte-buffers",
        "pools": [{"id": "arena", "capacity": 8}],
        "buffers": [{"id": str(i), "size": 2, "allowed_pools": ["arena"], "intervals": [[0, 2]]}
                    for i in range(3)]})
    candidate = [{"id": str(i), "pool": "arena", "offset": 2 * i} for i in range(3)]
    backend = _backend(root)
    good = certificates.certify(instance, candidate, backend)
    if good["evidence"]["status"] != "checked optimal":
        raise CertificateError(f"real LRAT optimality check failed: {good['evidence']}")
    directory = Path(good["evidence"]["artifacts"]["directory"])
    corrupt = directory / "corrupt.lrat"
    corrupt.write_text("999999 0 0\n", encoding="ascii")
    bad = certificates.certify(instance, candidate, backend, certificate_path=corrupt)
    if bad["evidence"]["certificate_status"] != "unknown":
        raise CertificateError("corrupt LRAT proof was accepted")
    oversized = [*candidate[:-1], {"id": "2", "pool": "arena", "offset": 6}]
    counterexample = certificates.certify(instance, oversized, backend)
    if "counterexample" not in counterexample or counterexample["evidence"]["status"] != "checked feasible":
        raise CertificateError("false optimum was not refuted by a checked smaller layout")
    repeated = certificates.replay(instance, good, backend)
    if repeated["evidence"]["status"] != "checked optimal":
        raise CertificateError("saved certificate did not replay")
    result = {"status": "passed", "instance": asdict(instance), "optimality": good,
              "corrupt_certificate": bad, "false_optimum": counterexample, "replayed": repeated,
              "measurement_scope": "finite synthetic placement; no source or target refinement"}
    (workspace(root) / "demo.json").write_bytes(_json(result))
    return result


def proof(root: Path) -> dict[str, Any]:
    """Focused native Rocq compilation for this lane's encoding theorem only."""
    directory = workspace(root) / "proof"
    directory.mkdir(parents=True, exist_ok=True)
    source = root / "proofs/MemoryPlannerCertificates.v"
    copied = directory / source.name
    copied.write_bytes(source.read_bytes())
    compiled = _run([*env.rocq_command(), "-q", str(copied)], directory, "compile.log")
    _run([*env.rocqchk_command(), "-silent", "-Q", str(directory), "", "MemoryPlannerCertificates"],
         directory, "recheck.log")
    return {"status": "passed", "source_sha256": digest(source),
            "vo_sha256": digest(copied.with_suffix(".vo")),
            "assumptions": compiled.stdout, "scope": certificates.evidence_scope(),
            "theorem_scope": "one-hot finite constraint model; no Python refinement or instance LRAT replay"}


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise CertificateError("nonfinite JSON number")
    return result


def _nonfinite_constant(value: str) -> object:
    raise CertificateError(f"nonfinite JSON number: {value}")


def read_json(path: Path, inputs: dict[str, str]) -> object:
    """Reject ambiguous JSON and identify the exact bytes that were parsed."""
    data = path.read_bytes()
    inputs[str(path)] = digest_bytes(data)
    hook = partial(unique_object, duplicate_error=lambda key: ValueError(f"duplicate JSON field: {key}"))
    return json.loads(data, object_pairs_hook=hook, parse_float=_finite_float,
                      parse_constant=_nonfinite_constant)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py memory-certificates", description=__doc__)
    parser.add_argument("action", choices=("setup", "demo", "encode", "certify", "verify", "proof"))
    parser.add_argument("--instance", metavar="FILE", type=Path, help="portable planning instance JSON")
    parser.add_argument("--candidate", metavar="FILE", type=Path,
                        help="candidate placement JSON used to derive the strict objective bound")
    parser.add_argument("--lrat", metavar="FILE", type=Path,
                        help="certificate supplied to certify by an external producer")
    parser.add_argument("--evidence", metavar="FILE", type=Path,
                        help="saved certificate receipt JSON for verify")
    parser.add_argument("--bound", metavar="BYTES", type=int,
                        help="upper bound on total pool height for encode")
    parser.add_argument("--pool-limits", metavar="FILE", type=Path,
                        help="JSON object with a limit for every pool")
    parser.add_argument("--conflict-budget", metavar="N", type=int, default=10000,
                        help="solver conflict limit (default %(default)s)")
    parser.add_argument("--timeout", metavar="SECONDS", type=int, default=30,
                        help="wall-clock time limit (default %(default)s)")
    parser.add_argument("--max-domain-values", metavar="N", type=int, default=4096,
                        help="finite domain size limit (default %(default)s)")
    parser.add_argument("--dimacs", action="store_true", help="write DIMACS when encoding")
    parser.add_argument("--json", action="store_true", help="request the default JSON output")
    args = parser.parse_args(argv)
    inputs: dict[str, str] = {}
    try:
        if args.action == "setup":
            result = setup(find_root())
        elif args.action == "demo":
            result = demo(find_root())
        elif args.action == "proof":
            result = proof(find_root())
        else:
            if args.instance is None:
                raise CertificateError("--instance is required")
            instance = planner.parse_instance(read_json(args.instance, inputs))
            candidate = read_json(args.candidate, inputs) if args.candidate else None
            pool_limits = read_json(args.pool_limits, inputs) if args.pool_limits else None
            if args.candidate and not isinstance(candidate, list):
                raise CertificateError("candidate placement must be a JSON array")
            if pool_limits is not None and not isinstance(pool_limits, dict):
                raise CertificateError("pool limits must be a JSON object")
            if args.pool_limits and pool_limits is None:
                raise CertificateError("pool limits must be a JSON object")
            limits = certificates.Limits(max_domain_values=args.max_domain_values)
            if args.action == "encode":
                bound = args.bound
                if candidate is not None:
                    if bound is not None:
                        raise CertificateError("encode accepts candidate or bound, not both")
                    bound = sum(planner.pool_heights(instance, candidate).values()) - 1
                encoded = certificates.encode(instance, objective_bound=bound,
                                              pool_limits=pool_limits, limits=limits)
                if args.dimacs:
                    print(encoded.dimacs(), end="")
                    return 0
                result = encoded.identity()
            elif args.action == "verify":
                if args.evidence is None:
                    raise CertificateError("verify requires --evidence")
                result = certificates.replay(instance, read_json(args.evidence, inputs), _backend(find_root()),
                                             input_sha256=inputs, limits=limits, timeout=args.timeout)
            else:
                if args.bound is not None:
                    raise CertificateError("certify derives its strict bound from --candidate")
                result = certificates.certify(instance, candidate, _backend(find_root()), certificate_path=args.lrat,
                                              pool_limits=pool_limits, limits=limits,
                                              conflict_budget=args.conflict_budget, timeout=args.timeout,
                                              input_sha256=inputs)
    except (ValueError, OSError, TypeError) as error:
        print(json.dumps({"status": "unknown", "findings": [str(error)],
                          "input_sha256": inputs, "scope": certificates.evidence_scope()}, indent=2))
        return 1
    if inputs:
        result["input_sha256"] = inputs
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.action in {"certify", "verify"}:
        return 0 if result["evidence"]["certificate_status"] == "checked LRAT refutation" else 1
    return 0
