# SPDX-License-Identifier: Apache-2.0
"""Build the pinned native tools and bind ArenaPlan's optional LRAT replay to FreeHold evidence."""

import json
import shutil
import subprocess
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from arenaplan import certificates
from arenaplan.certificates import (
    DEFAULT_LIMITS,
    ENCODING_VERSION,
    CertificateError,
    Encoding,
    EncodingLimit,
    EncodingLimitError,
    Limits,
    assignment_for_placement,
    decode_assignment,
    encode,
    evidence_scope,
)
from arenaplan.certificates import run_process as _process
from vos import arenaplan_pin, env
from vos import memory_planner as planner
from vos.receipts import digest_bytes as _sha

__all__ = [
    "DEFAULT_LIMITS",
    "ENCODING_VERSION",
    "CertificateError",
    "Encoding",
    "EncodingLimit",
    "EncodingLimitError",
    "Limits",
    "assignment_for_placement",
    "certify",
    "decode_assignment",
    "demo",
    "encode",
    "evidence_scope",
    "proof",
    "replay",
    "setup",
    "workspace",
]

MANIFEST = "tools/memory-planner/certificates.json"
HARNESS = "tools/arenaplan/native/certificates/checker_main.cpp"


def _json(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def workspace(root: Path) -> Path:
    result = (env.lane_root(env.lane_of(root)) / "memory-certificates").resolve()
    if not result.is_relative_to(Path("/root/build")) or result.is_relative_to(root.resolve()):
        raise CertificateError("external checker outputs require this lane's native /root/build directory")
    return result


def _run(command: list[str], cwd: Path, log: str, *, timeout: int = 60,
         accepted: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                            check=False, timeout=timeout)
    (cwd / log).write_text(result.stdout + result.stderr, encoding="utf-8", newline="")
    if result.returncode not in accepted:
        raise CertificateError(f"command failed with {result.returncode}: {command[0]}; "
                               f"{result.stderr[-2000:]}; see {cwd / log}")
    return result


def setup(root: Path) -> dict[str, Any]:
    """Fetch pinned MIT-licensed upstreams into this lane and compile native tools."""
    root = root.resolve()
    output = workspace(root)
    output.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    checker = manifest["checker"]
    checker_dir = output / "lrat_isa"
    for entry in checker["files"]:
        relative = Path(entry["path"])
        target = (checker_dir / relative).resolve()
        if relative.is_absolute() or not target.is_relative_to(checker_dir):
            raise CertificateError("upstream checker path escapes owned output")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_file() and _sha(target.read_bytes()) == entry["sha256"]:
            continue
        address = f"https://raw.githubusercontent.com/lammich/lrat_isa/{checker['commit']}/{relative.as_posix()}"
        with urlopen(address, timeout=30) as response:
            data = response.read(1024 * 1024)
        if _sha(data) != entry["sha256"]:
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
    if head != producer["commit"] or _sha((producer_dir / "LICENSE").read_bytes()) != producer["license_sha256"]:
        raise CertificateError("producer checkout or license does not match reviewed pin")
    _run(["git", "diff", "--exit-code", "HEAD", "--"], producer_dir, "source-check.log")
    _run(["./configure"], producer_dir, "configure.log")
    _run(["make", "-j2"], producer_dir, "build.log", timeout=180)
    executables = {"checker": code / "lrat_isa", "producer": producer_dir / "build/cadical"}
    result = {"manifest_sha256": _sha((root / MANIFEST).read_bytes()),
              "pins": {"checker": checker["commit"], "producer": producer["commit"]},
              "executables": {key: {"path": str(path), "sha256": _sha(path.read_bytes())}
                              for key, path in executables.items()},
              "compiler": {"path": clang, "sha256": _sha(Path(clang).resolve().read_bytes())},
              "harness_sha256": _sha(harness.read_bytes()),
              "checker_endpoint": checker["proof_endpoint"]}
    (output / "toolchain.json").write_bytes(_json(result))
    return result


def _tools(root: Path) -> dict[str, Any]:
    """Check all immutable checker inputs and recorded binaries again at every use."""
    output = workspace(root)
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    receipt = json.loads((output / "toolchain.json").read_text(encoding="utf-8"))
    if receipt["manifest_sha256"] != _sha((root / MANIFEST).read_bytes()):
        raise CertificateError("toolchain manifest changed; run setup")
    if receipt["checker_endpoint"] != manifest["checker"]["proof_endpoint"]:
        raise CertificateError("checker endpoint differs from the reviewed manifest")
    if receipt["harness_sha256"] != _sha((root / HARNESS).read_bytes()):
        raise CertificateError("checker I/O harness changed; run setup")
    for entry in manifest["checker"]["files"]:
        path = output / "lrat_isa" / entry["path"]
        if _sha(path.read_bytes()) != entry["sha256"]:
            raise CertificateError(f"pinned checker source changed: {entry['path']}")
    expected = {"checker": output / "lrat_isa/code/lrat_isa",
                "producer": output / "cadical/build/cadical"}
    for role, path in expected.items():
        item = receipt["executables"][role]
        if item["path"] != str(path) or item["sha256"] != _sha(path.read_bytes()):
            raise CertificateError(f"{role} executable differs from checked build receipt")
        if receipt["pins"][role] != manifest[role]["commit"]:
            raise CertificateError(f"{role} pin changed")
    return receipt


def _source_identity(root: Path) -> dict[str, str]:
    return arenaplan_pin.source_identity(
        root, "tools/vos/memory_planner_certificates.py", "tools/vos/cli/memory_planner_certificates.py",
        MANIFEST)


def _backend(root: Path) -> certificates.Backend:
    root = root.resolve()
    return certificates.Backend(
        workspace=lambda: workspace(root), tools=lambda: _tools(root),
        source_identity=lambda: _source_identity(root), process=_process,
        assumptions=("Authored I/O, native compiler retargeting and runtime preserve upstream LLVM semantics.",
                     "R-05-011b/R-15-094: this evidence grounds no refinement or admitted verdict."))


def certify(instance: planner.Instance, candidate: object, root: Path, *,
            certificate_path: Path | None = None, pool_limits: dict[str, int] | None = None,
            limits: Limits = DEFAULT_LIMITS, conflict_budget: int = 10000,
            timeout: int = 30, input_sha256: dict[str, str] | None = None) -> dict[str, Any]:
    return certificates.certify(instance, candidate, _backend(root), certificate_path=certificate_path,
                                pool_limits=pool_limits, limits=limits, conflict_budget=conflict_budget,
                                timeout=timeout, input_sha256=input_sha256)


def replay(instance: planner.Instance, report: object, root: Path, *,
           limits: Limits = DEFAULT_LIMITS, timeout: int = 30,
           input_sha256: dict[str, str] | None = None) -> dict[str, Any]:
    return certificates.replay(instance, report, _backend(root), limits=limits, timeout=timeout,
                               input_sha256=input_sha256)


def demo(root: Path) -> dict[str, Any]:
    """Exercise real producer/checker, invalid LRAT, and a feasible smaller layout."""
    instance = planner.parse_instance({"name": "three-conflicting-two-byte-buffers",
        "pools": [{"id": "arena", "capacity": 8}],
        "buffers": [{"id": str(i), "size": 2, "allowed_pools": ["arena"], "intervals": [[0, 2]]}
                    for i in range(3)]})
    candidate = [{"id": str(i), "pool": "arena", "offset": 2 * i} for i in range(3)]
    good = certify(instance, candidate, root)
    if good["evidence"]["status"] != "checked optimal":
        raise CertificateError(f"real LRAT optimality check failed: {good['evidence']}")
    directory = Path(good["evidence"]["artifacts"]["directory"])
    corrupt = directory / "corrupt.lrat"
    corrupt.write_text("999999 0 0\n", encoding="ascii")
    bad = certify(instance, candidate, root, certificate_path=corrupt)
    if bad["evidence"]["certificate_status"] != "unknown":
        raise CertificateError("corrupt LRAT proof was accepted")
    oversized = [*candidate[:-1], {"id": "2", "pool": "arena", "offset": 6}]
    counterexample = certify(instance, oversized, root)
    if "counterexample" not in counterexample or counterexample["evidence"]["status"] != "checked feasible":
        raise CertificateError("false optimum was not refuted by a checked smaller layout")
    repeated = replay(instance, good, root)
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
    return {"status": "passed", "source_sha256": _sha(source.read_bytes()),
            "vo_sha256": _sha(copied.with_suffix(".vo").read_bytes()),
            "assumptions": compiled.stdout, "scope": evidence_scope(),
            "theorem_scope": "one-hot finite constraint model; no Python refinement or instance LRAT replay"}
