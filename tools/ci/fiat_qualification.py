#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rebuild and replay Fiat-Crypto against the exact Sail support base export."""

import difflib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fiat_crypto_emit as fiat  # noqa: E402
from ci import bootstrap_instrument, opam_candidate  # noqa: E402
from ci import sail_support_route as support  # noqa: E402
from vos import compiler_component, opam_client, proofenv, receipts  # noqa: E402
from vos.pyversion import require_supported  # noqa: E402

VECTORS = "tools/fiat_crypto_vectors.py"
LICENSES = "docs/implementation/retained-evidence/dependencies-20261019/fiat/licenses.json"
FILES = ("rocq.lock", "after.lock", "manifest.json", "build.json", "emit.json", "check.json",
         "fiat-vectors.json", "build.log")
NATIVE = Path("/root/build/lane-fiat-replay")
OPAM = Path("/root/.opam")


def selected_lock() -> Path:
    selected = support.recipe(ROOT, opam_candidate=support.candidate_enabled())
    return support.asset(ROOT, selected["base_lock"])


def stage(root: Path, lock: Path) -> None:
    """Select a lock in a scratch copy without changing the checked-in manifest."""
    for name in (fiat.EMITTER, VECTORS, *fiat.ARTIFACTS, fiat.PROOF_LOCK):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(lock if name == fiat.PROOF_LOCK else ROOT / name, target)


def sources(source: Path, archives: Path) -> Path:
    """Archive just the gitlinks in the reviewed manifest, in parent-first order."""
    archives.mkdir()
    parent = ROOT / "upstream/fiat-crypto"
    rows = []
    repos = {ROOT}
    manifest = support.load(ROOT / fiat.MANIFEST)
    fiat.verify_record(ROOT, fiat.PIN)
    for index, item in enumerate(manifest["sources"]):
        repo = parent / item["path"]
        if not repo.resolve().is_relative_to(parent) or ".." in repo.parts:
            raise ValueError("Fiat gitlink escapes the pinned source")
        owner = next(path for path in repo.parents if path in repos)
        relative = repo.relative_to(owner).as_posix()
        entry = subprocess.check_output(["git", "ls-tree", "HEAD", "--", relative], cwd=owner, text=True)
        if entry != f"160000 commit {item['revision']}\t{relative}\n":
            raise ValueError(f"expected an exact gitlink for {repo}")
        subprocess.run(["git", "-c", "url.https://github.com/.insteadOf=git@github.com:",
                        "submodule", "update", "--init", "--depth=1", "--", relative], cwd=owner, check=True)
        repos.add(repo)
        archive = archives / f"{index}.tar"
        subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive",
                        "--format=tar", f"--output={archive}", "HEAD"], cwd=repo, check=True)
        if receipts.digest(archive) != item["archive_sha256"]:
            raise ValueError(f"unexpected source archive for {repo}")
        if repo == parent:
            # The build queries Git. Keep only the pinned parent index and
            # unpack the actual archive inputs into its empty working tree.
            subprocess.run(["git", "clone", "--no-checkout", str(parent), str(source)], check=True)
            subprocess.run(["git", "read-tree", "HEAD"], cwd=source, check=True)
        with tarfile.open(archive) as stream:
            stream.extractall(source / item["path"], filter="data")
        rows.append({"archive": archive.name, "path": item["path"], "revision": item["revision"]})
    receipt = archives / "manifest.json"
    receipts.write(receipt, rows)
    fiat.verify_source_tree(source, receipt)
    licenses = support.load(ROOT / LICENSES)["files"]
    if {row["source"] for row in licenses} != {row["path"] for row in rows}:
        raise ValueError("missing Fiat license readings")
    for row in licenses:
        if receipts.digest(source / row["source"] / row["file"]) != row["sha256"]:
            raise ValueError(f"Fiat license changed in {row['source']}")
    return receipt


def build_generator(source: Path, upload: Path, lock: Path) -> Path:
    packages = dict(entry.split(".", 1) for entry in compiler_component.installed(lock.read_text(encoding="utf-8")))
    prover, ocaml = packages["rocq-core"], packages["ocaml-base-compiler"]
    switch = f"verifiedos-rocq-{prover}-ocaml-{ocaml}"
    prefix = OPAM / switch / "bin"
    client = NATIVE / "bin/opam"
    client.parent.mkdir()
    opam_client.install(client, platform.machine())
    jobs = proofenv.worker_jobs(2048, label="Fiat replay")
    os.environ.update(OPAMROOT=str(OPAM), OPAMJOBS=str(jobs), OPAMYES="1", OPAMCOLOR="never",
                      PATH=str(client.parent) + os.pathsep + os.environ["PATH"])
    repositories = opam_client.ROCQ_REPOSITORIES
    metadata = NATIVE / "repositories"
    for command in opam_client.frozen_route(OPAM, metadata, repositories):
        subprocess.run(command, cwd=NATIVE, check=True)
    opam_client.verify_frozen_root(OPAM, metadata, repositories)
    opam_client.prepare_compiler_install(OPAM)
    subprocess.run(["opam", "switch", "create", switch, "--empty", "--no-switch", bootstrap_instrument.REPOS,
                    "-y"], cwd=NATIVE, check=True)
    subprocess.run(["opam", "switch", "import", str(lock), f"--switch={switch}", "-y"], cwd=NATIVE, check=True)
    subprocess.run(["opam", "switch", "set-invariant", f"--switch={switch}", "--no-action",
                    f"ocaml-base-compiler.{ocaml}", "-y"], cwd=NATIVE, check=True)

    def export(name: str) -> str:
        path = upload / name
        subprocess.run(["opam", "switch", "export", f"--switch={switch}", str(path)], cwd=NATIVE, check=True)
        if path.read_bytes() != lock.read_bytes():
            raise ValueError(f"Fiat {name} differs from selected replay lock")
        return receipts.digest(path)

    before = export("rocq.lock")
    if (subprocess.check_output([prefix / "rocq", "--version"], text=True).splitlines()[:1]
            != [f"The Rocq Prover, version {prover}"]
            or subprocess.check_output([prefix / "ocamlc", "-version"], text=True).strip() != ocaml):
        raise ValueError("Fiat compiler versions differ from the replay lock")
    binary = source / "src/ExtractionOCaml/fiat_crypto"
    if binary.exists():
        raise ValueError("generator already exists before build")
    command = ["opam", "exec", f"--switch={switch}", "--", "make", "-j2", "SKIP_BEDROCK2=1",
               f"COQC={prefix}/rocq c", "standalone-unified-ocaml"]
    with (upload / "build.log").open("wb") as log:
        subprocess.run(command, cwd=source, stdout=log, stderr=subprocess.STDOUT, check=True)
    after = export("after.lock")
    receipts.write(upload / "build.json", {
        "command": command, "exit": 0, "source_pin": fiat.PIN,
        "generator_executable": str(binary), "generator_sha256": receipts.digest(binary),
        "environment": {"switch": switch, "prover": prover, "ocaml": ocaml,
                        "lock_sha256": receipts.digest(lock), "export_before_sha256": before,
                        "export_after_sha256": after}})
    return binary


def validate(root: Path, upload: Path, lock: Path) -> None:
    """Check raw and wrapped parity against production, then validate the new provenance."""
    if any((upload / name).read_bytes() != lock.read_bytes() for name in ("rocq.lock", "after.lock")):
        raise ValueError("Fiat exports do not match the selected base lock")
    current = support.load(ROOT / fiat.MANIFEST)
    manifest = support.load(upload / "manifest.json")
    if any(current[name] != manifest[name] for name in ("sources", "outputs", "recipes", "owners")):
        raise ValueError("Fiat source, output or recipe changed")
    shutil.copyfile(upload / "manifest.json", root / fiat.MANIFEST)
    fiat.verify_record(root, fiat.PIN)
    generator = {key: manifest[key] for key in ("generator_executable", "generator_sha256")}
    if support.load(upload / "build.json") != {
            **generator, "source_pin": fiat.PIN, "command": manifest["build_command"],
            "environment": manifest["build_environment"], "exit": 0}:
        raise ValueError("Fiat build receipt differs from emission manifest")
    for name in ("emit.json", "check.json"):
        report = support.load(upload / name)
        expected = [{"command": ["fiat_crypto", *recipe], "exit": 0,
                     "stdout": f"{header}.run{run}.stdout", "stderr": f"{header}.run{run}.stderr",
                     "stderr_sha256": receipts.digest_bytes(b""),
                     "stdout_sha256": current["outputs"][header]["raw_sha256"]}
                    for header, recipe in fiat.RECIPES.items() for run in (1, 2)]
        if report != {**generator, "outputs": current["outputs"], "invocations": expected}:
            raise ValueError(f"missing or different Fiat invocations in {name}")
    vectors = support.load(upload / "fiat-vectors.json")
    if vectors["fields"] != {header.removesuffix("_32.h"): {
            "pairs": 377, "operation_results": 3393, "header_sha256": entry["header_sha256"]}
            for header, entry in current["outputs"].items()}:
        raise ValueError("incomplete Fiat vector population or changed header")


def review_patch(upload: Path, lock: Path) -> bytes:
    """Describe the trial's base changes for review. The other Q45 consumers qualify separately."""
    if not support.candidate_enabled() or lock != selected_lock():
        raise ValueError("only the selected candidate can produce a review patch")
    recipe = ROOT / support.RECIPE
    old = support.recipe(ROOT)["base_lock"]
    previous = old["sha256"].encode()
    if old["path"] != fiat.PROOF_LOCK or recipe.read_bytes().count(previous) != 1:
        raise ValueError("review the changed Sail support lock binding")
    changes = opam_candidate.replacements(ROOT)
    if not changes:
        # Replaying an adopted lock cannot propose new production generator provenance.
        if previous != receipts.digest(lock).encode():
            raise ValueError("the production replay lock differs from the reviewed export")
        return b""
    changes[ROOT / fiat.PROOF_LOCK] = lock.read_bytes()
    changes[ROOT / fiat.MANIFEST] = (upload / "manifest.json").read_bytes()
    changes[recipe] = recipe.read_bytes().replace(previous, receipts.digest(lock).encode())
    patch = bytearray()
    for path, data in changes.items():
        name = path.relative_to(ROOT).as_posix().encode()
        before = path.read_bytes()
        if not before.endswith(b"\n") or not data.endswith(b"\n") or before == data:
            raise ValueError(f"expected distinct newline-terminated inputs in {path}")
        patch.extend(b"".join(difflib.diff_bytes(
            difflib.unified_diff, before.splitlines(keepends=True), data.splitlines(keepends=True),
            fromfile=b"a/" + name, tofile=b"b/" + name)))
    return bytes(patch)


def result(upload: Path, lock: Path) -> dict[str, Any]:
    files = (*FILES, "review.patch") if support.candidate_enabled() else FILES
    return {"schema": "freehold-fiat-replay/1", "status": "passed",
            "revision": os.environ["TESTED_REVISION"], "run_id": os.environ["GITHUB_RUN_ID"],
            "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "opam_candidate": support.candidate_enabled(),
            "lock": lock.relative_to(ROOT).as_posix(), "lock_sha256": receipts.digest(lock),
            "evidence": receipts.file_digests(upload, files)}


def build(upload: Path, lock: Path) -> None:
    github_output = Path(os.environ.pop("GITHUB_OUTPUT"))
    if OPAM.exists() or OPAM.is_symlink():
        raise ValueError("Fiat replay requires an empty native root")
    NATIVE.mkdir(parents=True)
    upload.mkdir()
    root, source = NATIVE / "checkout", NATIVE / "source"
    stage(root, lock)
    archived = sources(source, NATIVE / "archives")
    binary = build_generator(source, upload, lock)
    for mode in ("emit", "check"):
        work = NATIVE / mode
        work.mkdir()
        args = ["--build-receipt", str(upload / "build.json")] if mode == "emit" else []
        subprocess.run([sys.executable, root / fiat.EMITTER, "--" + mode, "--generator", binary,
                        "--work-dir", work, "--source-receipt", archived, *args], check=True)
        shutil.copyfile(work / "fiat-emission.json", upload / f"{mode}.json")
    for name in fiat.RECIPES:
        if (root / fiat.DESTINATION / name).read_bytes() != (ROOT / fiat.DESTINATION / name).read_bytes():
            raise ValueError(f"Fiat replay changed {name}")
    vectors = NATIVE / "vectors"
    subprocess.run([sys.executable, root / VECTORS, "--work-dir", vectors], check=True)
    shutil.copyfile(vectors / "fiat-vectors.json", upload / "fiat-vectors.json")
    shutil.copyfile(root / fiat.MANIFEST, upload / "manifest.json")
    validate(root, upload, lock)
    if support.candidate_enabled():
        with receipts.atomic_path(upload / "review.patch") as pending:
            pending.write_bytes(review_patch(upload, lock))
    path = upload / "result.json"
    receipts.write(path, result(upload, lock))
    with github_output.open("a", encoding="utf-8") as output:
        output.write(f"result_sha256={receipts.digest(path)}\n")


def verify(upload: Path, lock: Path) -> None:
    path = upload / "result.json"
    if (os.environ["FIAT_JOB"] != "success" or receipts.digest(path) != os.environ["FIAT_RESULT_SHA256"]
            or support.load(path) != result(upload, lock)):
        raise ValueError("Fiat replay did not pass for this revision, run, attempt and lock")
    with tempfile.TemporaryDirectory(prefix="fiat-verify-") as directory:
        root = Path(directory)
        stage(root, lock)
        validate(root, upload, lock)
    patch = upload / "review.patch"
    if support.candidate_enabled():
        if patch.read_bytes() != review_patch(upload, lock):
            raise ValueError("Fiat review patch differs from the selected trial")
    elif patch.exists():
        raise ValueError("production replay cannot propose a candidate patch")


def main() -> None:
    require_supported(ROOT)
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Fiat replay requires a hosted qualification job")
    support.guarded_revision(ROOT, os.environ["TESTED_REVISION"], os.environ["GITHUB_SHA"], os.environ["GITHUB_REF"])
    lock = selected_lock()
    match sys.argv[1:]:
        case ["prepare"]:
            bootstrap_instrument.system_packages(True)
        case ["build", directory]:
            build(Path(directory), lock)
        case ["verify", directory]:
            verify(Path(directory), lock)
        case _:
            raise SystemExit("expected prepare, build DIRECTORY or verify DIRECTORY")


if __name__ == "__main__":
    main()
