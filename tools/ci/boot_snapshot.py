#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind each boot runner to the full model produced by its campaign."""

import argparse
import os
import platform
import re
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vos import model_build_receipt, receipts
from vos.model_snapshot import model_snapshot, read


def libraries(folder: Path) -> None:
    """Require this runner's loader to resolve exactly the snapshot's shared library bytes."""
    linked = subprocess.check_output(["ldd", str(folder / "sail_riscv_sim")], text=True, timeout=30)
    actual = {}
    for mapped, loader in re.findall(r"=>\s+(/\S+)|^\s*(/\S+)", linked, re.MULTILINE):
        path = Path(mapped or loader)
        actual[path.name] = receipts.digest(path.resolve(strict=True))
    expected = read(folder / "system-libraries.json")
    if ("not found" in linked or "libgmp.so.10" not in actual or "libc.so.6" not in actual
            or actual != {name: item["sha256"] for name, item in expected.items()}):
        raise ValueError("runner libraries differ from the full simulator build")


def restore(archive: Path, expected: str, root: Path, home: Path,
            revision: str, repository: str, run: str) -> None:
    """Unpack the authenticated artifact into a fresh runner directory and validate it."""
    if not re.fullmatch("[0-9a-f]{64}", expected) or receipts.digest(archive) != expected:
        raise ValueError("campaign model archive differs from the producer's output")
    home.mkdir()
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            path = Path(member.name)
            if (not (member.isfile() or member.isdir()) or not path.parts
                    or path.parts[0] != "model-snapshot" or ".." in path.parts):
                raise ValueError("unexpected model snapshot member")
        source.extractall(home, filter="data")
    folder = home / "model-snapshot"
    record = model_snapshot(folder, revision, platform.machine(), repository)
    if record["run_url"] != f"{repository}/actions/runs/{run}":
        raise ValueError("snapshot belongs to another campaign")
    simulator = folder / "sail_riscv_sim"
    build = folder / "model-build.json"
    receipt = read(build)
    model_build_receipt.require_build(receipt, record["files"][simulator.name], receipts.inputs(root, "model"))
    if receipt["log_sha256"] != record["files"]["model-build.log"]:
        raise ValueError("model build log differs from the receipt")
    libraries(folder)
    (home / "build").mkdir()
    receipts.write(home / "logs/boot-model.json", {
        "archive": expected, "simulator": str(simulator), "receipt": str(build),
        "simulator_sha256": record["files"][simulator.name], "receipt_sha256": record["files"][build.name],
    })


def check_shard(report: Path, expected: str) -> None:
    """Refuse a previous shard if a rerun replaced the campaign model."""
    binding = read(report.parents[2] / "logs/boot-model.json")
    result = read(report)
    if binding["archive"] != expected:
        raise ValueError(f"{report} used another model snapshot")
    # Interrupted shards still reach the normal join as failed evidence.
    if "inputs_sha256" in result or result.get("passed") is True:
        for field in ("simulator", "receipt"):
            if result["inputs_sha256"].get(binding[field]) != binding[field + "_sha256"]:
                raise ValueError(f"{report} differs from the verified {field}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", type=Path)
    mode.add_argument("--reports", nargs="*", type=Path)
    args = parser.parse_args()
    try:
        digest = os.environ["MODEL_SHA256"]
        if args.archive is not None:
            restore(args.archive, digest, Path(os.environ["GITHUB_WORKSPACE"]), Path.home() / "freehold-guest",
                    os.environ["CAMPAIGN_REVISION"], "https://github.com/" + os.environ["GITHUB_REPOSITORY"],
                    os.environ["GITHUB_RUN_ID"])
        else:
            for report in args.reports:
                check_shard(report, digest)
    except (KeyError, OSError, TypeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"FAIL campaign model: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
