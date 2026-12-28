# SPDX-License-Identifier: Apache-2.0
"""Fixture-only controls for the independent hosted Fiat-Crypto replay."""

import gzip
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from functools import partial
from pathlib import Path
from unittest.mock import patch

import fiat_crypto_emit as fiat
from ci import fiat_qualification as replay
from ci import sail_support_route as support
from tests import test_fanout_ci as workflows
from tests.harness import TOOLS, Case, ensure
from vos import jsonutil, receipts


def refuses(action: Callable[[], object]) -> None:
    try:
        action()
    except ValueError, OSError:
        return
    raise AssertionError("invalid Fiat qualification evidence accepted")


def fixture(upload: Path, lock: Path) -> None:
    manifest = support.load(replay.ROOT / fiat.MANIFEST)
    environment = manifest["build_environment"]
    old = environment["prover"]
    version = "9.3.1" if support.candidate_enabled() else old
    for key in ("prover", "switch"):
        environment[key] = environment[key].replace(old, version)
    for key in ("lock_sha256", "export_before_sha256", "export_after_sha256"):
        environment[key] = receipts.digest(lock)
    manifest["build_command"] = [arg.replace(old, version) for arg in manifest["build_command"]]
    generator = {"generator_executable": "/root/build/lane-fixture/fiat_crypto", "generator_sha256": "7" * 64}
    manifest.update(generator)
    receipts.write(upload / "manifest.json", manifest)
    receipts.write(upload / "build.json", {**generator, "command": manifest["build_command"],
        "environment": environment, "exit": 0, "source_pin": fiat.PIN})
    outputs = manifest["outputs"]
    # Use [real invocation rows](../../docs/implementation/retained-evidence/dependencies-20261019/fiat/independent-emission.json)
    # and [vector results](../../docs/implementation/retained-evidence/dependencies-20261019/fiat/vectors.json.archive.gz).
    # Raw generator bytes are identical. The wrapper and generator identities changed.
    retained = (replay.ROOT / replay.LICENSES).parent
    emission = support.load(retained / "independent-emission.json")
    for name in ("emit.json", "check.json"):
        receipts.write(upload / name, {**emission, **generator, "outputs": outputs})
    vectors = json.loads(gzip.decompress((retained / "vectors.json.archive.gz").read_bytes()),
                         object_pairs_hook=jsonutil.unique_object)
    for field, entry in vectors["fields"].items():
        entry["header_sha256"] = outputs[field + "_32.h"]["header_sha256"]
    receipts.write(upload / "fiat-vectors.json", vectors)
    (upload / "build.log").write_bytes(b"fixture")
    for name in ("rocq.lock", "after.lock"):
        shutil.copyfile(lock, upload / name)


def replay_identity(mode: str) -> None:
    with tempfile.TemporaryDirectory(prefix="fiat-fixture-") as directory, patch.dict(
            os.environ, TESTED_REVISION="a" * 40, GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="2",
            SAIL_SUPPORT_OPAM_CANDIDATE=mode, FIAT_JOB="success"):
        upload = Path(directory)
        lock = replay.selected_lock()
        fixture(upload, lock)
        result = upload / "result.json"
        proposed = upload / "review.patch"
        if mode == "true":
            proposed.write_bytes(replay.review_patch(upload, lock))
            ensure(not proposed.read_bytes(), "a repeated trial cannot propose an already adopted lock")
        else:
            refuses(partial(replay.review_patch, upload, lock))

        def check() -> None:
            replay.verify(upload, lock)

        def rebind() -> None:
            receipts.write(result, replay.result(upload, lock))
            os.environ["FIAT_RESULT_SHA256"] = receipts.digest(result)

        rebind()
        check()
        proposed.write_bytes(b"unrelated change")
        rebind()
        refuses(check)
        if mode == "true":
            proposed.write_bytes(replay.review_patch(upload, lock))
        else:
            proposed.unlink()
        rebind()
        for key, value in (("TESTED_REVISION", "b" * 40), ("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_ATTEMPT", "1"),
                           ("FIAT_RESULT_SHA256", "0" * 64), ("FIAT_JOB", "skipped"),
                           ("SAIL_SUPPORT_OPAM_CANDIDATE", "true" if mode == "false" else "false")):
            with patch.dict(os.environ, {key: value}):
                refuses(check)
        for name in replay.FILES:
            path = upload / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            refuses(check)
            if name.endswith(".lock"):
                rebind()
                refuses(check)
            path.write_bytes(original)
            rebind()
        for name in ("manifest.json", "emit.json", "check.json", "build.json", "fiat-vectors.json"):
            path = upload / name
            original = path.read_bytes()
            changed = support.load(path)
            if name == "manifest.json":
                changed["sources"][-1]["revision"] = "0" * 40
            elif name == "build.json":
                changed["exit"] = 1
            elif name == "fiat-vectors.json":
                changed["fields"]["p256"]["operation_results"] -= 1
            else:
                changed["invocations"][0]["stderr_sha256"] = receipts.digest_bytes(b"diagnostic")
                receipts.write(path, changed)
                rebind()
                refuses(check)
                del changed["invocations"][0]["stderr_sha256"]
                receipts.write(path, changed)
                rebind()
                refuses(check)
                changed = json.loads(original, object_pairs_hook=jsonutil.unique_object)
                changed["invocations"].pop()
            receipts.write(path, changed)
            rebind()
            refuses(check)
            path.write_bytes(original)
        rebind()
        check()


def pending_adoption() -> None:
    """Before adoption the review patch still carries all six bindings together."""
    targets = {fiat.PROOF_LOCK, fiat.MANIFEST, support.RECIPE, "tools/vos/proofenv.py",
               "tools/opam/proof-gate.lock", "tools/opam/sail.lock"}
    with tempfile.TemporaryDirectory(prefix="fiat-review-") as directory, patch.dict(
            os.environ, SAIL_SUPPORT_OPAM_CANDIDATE="true"):
        root = Path(directory)
        lock = replay.selected_lock()
        patch_file = root / "review.patch"
        shutil.copyfile(replay.ROOT / fiat.MANIFEST, root / "manifest.json")
        old = lock.read_bytes().replace(b"9.3.1", b"9.3.0").replace(b"3.25.0", b"3.24.2")
        for name in targets:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            data = (replay.ROOT / name).read_bytes().replace(b"9.3.1", b"9.3.0").replace(b"3.25.0", b"3.24.2")
            (root / name).write_bytes(data.replace(receipts.digest(lock).encode(), receipts.digest_bytes(old).encode()))
        recipe = support.recipe(replay.ROOT)
        for entry in (recipe["frozen_inventory"], *recipe["patches"], *recipe["probes"].values()):
            path = entry["path"]
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(replay.ROOT / path, root / path)
        reviewed = replay.opam_candidate.CANDIDATES
        (root / reviewed).mkdir(parents=True)
        for name in ("rocq.lock", *replay.opam_candidate.LOCKS.values()):
            shutil.copyfile(replay.ROOT / reviewed / name, root / reviewed / name)
        with patch.object(replay, "ROOT", root):
            patch_file.write_bytes(replay.review_patch(root, replay.selected_lock()))
        headers = [line for line in patch_file.read_text(encoding="utf-8").splitlines() if line.startswith("+++ ")]
        ensure(sorted(headers) == sorted("+++ b/" + name for name in targets),
               "review patch must stay within the six proof, replay and Sail inputs")
        subprocess.run(["git", "apply", "--check", str(patch_file)], cwd=root, check=True)
        ensure(receipts.digest(lock).encode() in patch_file.read_bytes(), "missing replay lock digest")


def archive_fixture() -> None:
    """Two local gitlinks exercise the archive and parent index without upstream downloads."""
    with tempfile.TemporaryDirectory(prefix="fiat-source-") as temporary, patch.dict(
            os.environ, GIT_ALLOW_PROTOCOL="file"):
        folder = Path(temporary).resolve()
        side, parent, child = (folder / name for name in ("project", "fiat", "nested"))

        def git(repo: Path, *args: str) -> str:
            return subprocess.check_output(["git", "-c", "user.name=Fiat fixture", "-c",
                "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
                "-c", "core.eol=lf", *args], cwd=repo, text=True).strip()

        rows = []
        licenses = []
        for repo, name, nested in ((child, "etc/nested", None), (parent, ".", child), (side, "", parent)):
            repo.mkdir()
            git(repo, "init", "-q")
            (repo / "LICENSE").write_bytes(repo.name.encode())
            git(repo, "add", "--", "LICENSE")
            if nested:
                subpath = "upstream/fiat-crypto" if repo == side else "etc/nested"
                (repo / ".gitmodules").write_text(
                    f'[submodule "test"]\n\tpath = {subpath}\n\turl = {nested.as_uri()}\n',
                    encoding="utf-8", newline="")
                git(repo, "add", "--", ".gitmodules")
                git(repo, "update-index", "--add", "--cacheinfo",
                    f"160000,{git(nested, 'rev-parse', 'HEAD')},{subpath}")
            git(repo, "commit", "-qm", "source")
            if repo == side:
                break
            archive = folder / (repo.name + ".tar")
            git(repo, "archive", "--format=tar", f"--output={archive}", "HEAD")
            rows.insert(0, {"path": name, "revision": git(repo, "rev-parse", "HEAD"),
                            "archive_sha256": receipts.digest(archive)})
            licenses.append({"source": name, "file": "LICENSE", "sha256": receipts.digest(repo / "LICENSE")})
        git(parent, "commit", "--allow-empty", "-qm", "later revision outside the trial")
        git(child, "commit", "--allow-empty", "-qm", "later revision outside the trial")
        receipts.write(side / fiat.MANIFEST, {"sources": rows})
        receipts.write(side / replay.LICENSES, {"files": licenses})
        with (patch.object(replay, "ROOT", side), patch.object(fiat, "PIN", rows[0]["revision"]),
              patch.object(fiat, "verify_record")):
            source = folder / "source"
            archive_receipt = replay.sources(source, folder / "archives")
            ensure(fiat.source_receipt(archive_receipt) == rows, "actual parent and nested archive bytes")
            (source / "etc/nested/LICENSE").write_bytes(b"changed")
            refuses(partial(fiat.verify_source_tree, source, archive_receipt))


def wiring() -> None:
    body = (TOOLS.parent / ".github/workflows/sail-support-qualification.yml").read_text(encoding="utf-8")
    jobs = workflows._workflow_jobs(body)
    build, join = jobs["fiat-replay"], jobs["join"]
    ensure("    needs: plan" in build and "    needs: [plan, build, import, fiat-replay]" in join,
           "the replay must follow the revision guard and precede the acceptance decision")
    ensure(build.index("fiat_qualification.py prepare") < build.index("fiat_qualification.py build")
           and 'exec setpriv --reuid="$SUDO_UID"' in build, "the isolated build must run as the runner")
    artifact = "name: fiat-replay-${{ github.run_id }}-${{ github.run_attempt }}"
    ensure(artifact in build and artifact in join and "needs.fiat-replay.outputs.result_sha256" in join
           and "needs.fiat-replay.result" in join
           and join.index("fiat_qualification.py verify") < join.index("sail_support_route.py join"),
           "the join must independently require the current replay artifact and verdict")


def cases() -> list[Case]:
    return [Case("candidate Fiat replay binds lock, generation and vectors", partial(replay_identity, "true")),
            Case("review patch binds a pending adoption", pending_adoption),
            Case("production Fiat replay binds lock, generation and vectors", partial(replay_identity, "false")),
            Case("Fiat archive collection uses the exact parent and nested gitlinks", archive_fixture),
            Case("Fiat replay requires its own successful current job", wiring)]
