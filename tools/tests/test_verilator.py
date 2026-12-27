# SPDX-License-Identifier: Apache-2.0
"""Verilator's source integrity and the executable the provisioner actually probes."""

import hashlib
import io
import os
import re
import tarfile
from argparse import Namespace
from contextlib import nullcontext
from subprocess import CompletedProcess
from unittest.mock import patch

from tests.harness import Case, ensure, sandbox_tree
from vos import env, proofenv
from vos.cli import provision, rtl


def _rejects_changed_archive_before_extraction() -> None:
    with sandbox_tree({"archive.tar.gz": "changed download"}) as root:
        work = root / "source"
        try:
            rtl._extract_verilator(root / "archive.tar.gz", work)
        except ValueError as error:
            ensure("SHA256" in str(error), "the refusal must name the failed integrity check")
        else:
            raise AssertionError("a changed source archive was accepted")
        ensure(not work.exists(), "no archive member may be extracted before integrity passes")


def _authenticated_archive_cannot_escape() -> None:
    with sandbox_tree({"README.md": "fixture"}) as root:
        archive = root / "archive.tar.gz"
        with tarfile.open(archive, "w:gz") as source:
            entry = tarfile.TarInfo("../escaped")
            entry.size = 1
            source.addfile(entry, io.BytesIO(b"x"))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        with patch.object(rtl, "VERILATOR_SHA256", digest):
            try:
                rtl._extract_verilator(archive, root / "source")
            except tarfile.FilterError:
                pass
            else:
                raise AssertionError("a path outside the source directory was accepted")
        ensure(not (root / "escaped").exists(), "archive paths must stay inside the source tree")


def _verified_archive_replaces_stale_source_tree() -> None:
    name = f"verilator-{rtl.VERILATOR_PIN}"
    with sandbox_tree({f"{name}/stale.o": "unverified object"}) as root:
        archive = root / "archive.tar.gz"
        with tarfile.open(archive, "w:gz") as source:
            entry = tarfile.TarInfo(f"{name}/source.txt")
            entry.size = 1
            source.addfile(entry, io.BytesIO(b"x"))
        with patch.object(rtl, "VERILATOR_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()):
            extracted = rtl._extract_verilator(archive, root)
        ensure((extracted / "source.txt").read_bytes() == b"x", "verified source must be extracted")
        ensure(not (extracted / "stale.o").exists(), "old build products must not enter a new build")


def _failed_repair_invalidates_receipt() -> None:
    # The prefix is read through env's binding of `build_root` and the lane through
    # `lane_root`, which reads proofenv's own, so the sandbox replaces both.
    with (sandbox_tree({"README.md": "fixture"}) as root,
          patch.object(env, "build_root", return_value=root),
          patch.object(proofenv, "build_root", return_value=root),
          patch.object(env, "lane_of", return_value="test"),
          patch.object(env, "hold_lock", return_value=nullcontext()),
          patch.object(rtl, "_verilator_version", return_value="0.000"),
          patch.object(rtl.shutil, "which", return_value="/usr/bin/verilator"),
          patch.object(rtl.subprocess, "run", return_value=CompletedProcess([], 0)),
          patch.object(rtl, "_extract_verilator", side_effect=ValueError("bad source"))):
        prefix = rtl.verilator_prefix()
        (prefix / "bin").mkdir(parents=True)
        (prefix / "bin/verilator").write_text("broken binary", encoding="utf-8")
        receipt = prefix / "source.sha256"
        receipt.write_text(rtl.VERILATOR_SHA256, encoding="utf-8")
        work = root / "lane-test" / f"verilator-{rtl.VERILATOR_PIN}-source"
        work.mkdir(parents=True)
        (work / f"verilator-{rtl.VERILATOR_PIN}.tar.gz").write_bytes(b"cached source")
        ensure(rtl.cmd_install(Namespace(jobs=1)) == 1, "the attempted repair must report failure")
        ensure(not receipt.exists(), "a failed repair must invalidate the previous completion receipt")
        ensure(rtl._verilator() is None, "the partial prefix must not select a PATH fallback")


def _provision_probes_the_selected_project_binary() -> None:
    with (sandbox_tree({"README.md": "fixture"}) as root,
          patch.object(env, "build_root", return_value=root)):
        binary = rtl.verilator_prefix() / "bin" / "verilator"
        binary.parent.mkdir(parents=True)
        binary.write_text("fixture", encoding="utf-8")
        engine = binary.with_name("verilator_bin")
        engine.write_text("engine", encoding="utf-8")
        for path in (binary, engine):
            path.chmod(0o755)
        with (patch.object(rtl.shutil, "which", return_value="/usr/bin/verilator"),
              patch.dict(os.environ, VERILATOR_BIN="", VERILATOR_ROOT="", VERILATOR_TEST_FLAGS=""),
              patch.object(provision, "_at_version",
                           return_value=provision.Found(True, rtl.VERILATOR_PIN)) as probe):
            (rtl.verilator_prefix() / "source.sha256").write_text(
                rtl.VERILATOR_SHA256, encoding="utf-8")
            ensure(not provision._verilator().present, "a source marker alone is insufficient")
            probe.assert_not_called()
            receipt = rtl.verilator_prefix() / rtl.VERILATOR_RECEIPT
            identity = rtl._verilator_identity()
            with patch.object(rtl, "_verilator_version", return_value=rtl.VERILATOR_PIN):
                rtl._seal_verilator(binary)
            ensure(rtl._verilator() == str(binary), "the project binary must be selected")
            ensure(provision._verilator().present, "the selected binary is what gets probed")
            probe.assert_called_once_with((str(binary), "--version"), rtl.VERILATOR_PIN)
            for key in ("VERILATOR_BIN", "VERILATOR_ROOT", "VERILATOR_TEST_FLAGS"):
                with patch.dict(os.environ, {key: "override"}):
                    ensure(rtl._verilator() is None, f"accepted {key} override")
            with patch.object(rtl, "_verilator_version") as version:
                for file in (binary, engine, receipt):
                    contents = file.read_bytes()
                    file.write_bytes(b"changed")
                    ensure(rtl._require_verilator([]) is None, f"accepted changed {file.name}")
                    file.unlink()
                    ensure(rtl._require_verilator([]) is None, f"accepted missing {file.name}")
                    file.write_bytes(contents)
                    file.chmod(0o755)
                with patch.object(rtl, "VERILATOR_SHA256", "0" * 64):
                    ensure(rtl._require_verilator([]) is None, "accepted stale source identity")
                version.assert_not_called()
            ensure(rtl._verified_verilator() == identity, "restored pair must validate")


def _pin_has_its_tag_identity() -> None:
    # A pin moved without its tag row leaves a regenerated archive nothing to be
    # re-authenticated against; the row is the tag object and the commit it tags.
    row = rtl.VERILATOR_TAGS.get(rtl.VERILATOR_PIN)
    ensure(row is not None, f"VERILATOR_PIN {rtl.VERILATOR_PIN} has no tag identity row")
    ensure(row is not None and len(row) == 2 and row[0] != row[1]
           and all(re.fullmatch(r"[0-9a-f]{40}", oid) for oid in row),
           f"the row is two distinct full object ids, got {row!r}")


def cases() -> list[Case]:
    return [
        Case("pin-has-its-tag-identity", _pin_has_its_tag_identity),
        Case("changed-archive-is-rejected", _rejects_changed_archive_before_extraction),
        Case("authenticated-archive-cannot-escape", _authenticated_archive_cannot_escape),
        Case("verified-archive-replaces-stale-source", _verified_archive_replaces_stale_source_tree),
        Case("failed-repair-invalidates-receipt", _failed_repair_invalidates_receipt),
        Case("provision-probes-project-binary", _provision_probes_the_selected_project_binary),
    ]
