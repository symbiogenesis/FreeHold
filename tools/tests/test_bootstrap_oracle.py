# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the CertiRocq installation, replay and Docker input selection."""

import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import IO
from unittest.mock import patch

from ci import bootstrap_oracle as oracle
from ci import oracle_archives, wasm_oracle_qualification
from tests.harness import Case, ensure
from vos import gallina, opam_client, receipts

_METADATA = 'opam-version: "2.0"\n'


def _refuse(check: Callable[[], object], message: str) -> None:
    try:
        check()
    except ValueError as error:
        ensure(message in str(error), f"{message!r} missing from {error}")
        return
    raise AssertionError(f"missing refusal for {message}")


def _candidate() -> str:
    packages = [f"ocaml-base-compiler.{gallina.ORACLE_REFRESH_OCAML}",
                f"rocq-core.{gallina.ORACLE_ROCQ_VERSION}", f"ocamlfind.{oracle.env.OCAMLFIND_VERSION}",
                f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}", *gallina.ORACLE_REFRESH_PACKAGES]
    return ("installed: [\n" + "".join(f'  "{entry}"\n' for entry in packages)
            + ']\npackage "rocq-certirocq" {\n'
            + f'version: "{gallina.CERTIROCQ_VERSION}"\n{_METADATA}}}\n')


def _boundaries() -> None:
    packages = wasm_oracle_qualification.PACKAGES
    ensure(packages == (*oracle.guest.packages(("rocq",)), "clang", "ccache", "gzip", "xz-utils")
           and packages.count("curl") == 1 and len(set(packages)) == len(packages),
           "the Wasm oracle must request each switch, compiler and archive prerequisite once")
    switch, steps = oracle.recipe(False)
    ensure(switch == gallina.ORACLE_SWITCH and str(oracle.LOCK) in steps[1]
           and "--no-action" in steps[-1], "production must import the qualified export")
    _refuse(lambda: oracle.recipe(False, Path("candidate")), "cannot replace")
    export = _candidate()
    oracle.check_export(export, _METADATA, True)
    _refuse(lambda: oracle.check_export(export, _METADATA, False), "qualified snapshot")
    _refuse(lambda: oracle.check_export(export, _METADATA + "build: []", True), "installed CertiRocq")
    _refuse(lambda: oracle.check_export(export.replace(gallina.ORACLE_REFRESH_PACKAGES[0], "other.1"),
                                       _METADATA, True), "missing oracle candidate")


def _install(path: Path, machine: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(machine.encode())


def _private_replay() -> None:
    switch, _ = oracle.recipe(True)
    payload = _candidate()

    def export(argv: tuple[str, ...], log: IO[str], *, declining: bool) -> None:
        ensure(declining and argv[:5] == ("opam", "switch", "export", "--full", "--freeze"),
               f"candidate needs a full frozen export: {argv}")
        target = Path(argv[-1])
        target.write_bytes(payload.encode())
        opam = Path(os.environ["OPAMROOT"])
        metadata = opam / switch / ".opam-switch/packages" / f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}"
        metadata.mkdir(parents=True)
        (metadata / "opam").write_bytes(_METADATA.encode())

    def initialize(opam: Path, log: IO[str], sources: Path, names: tuple[str, ...]
                   ) -> tuple[str, list[dict[str, str]]]:
        ensure(names == opam_client.ROCQ_REPOSITORIES and opam == Path(os.environ["OPAMROOT"]),
               "the candidate must use its own verified root")
        return "created", opam_client.frozen_manifest(sources, names)

    with (tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, ORACLE_BUILD="stock"),
          patch.dict(opam_client.OPAM_HASHES, {}, clear=True),
          patch.object(oracle.env, "worker_jobs", return_value=1),
          patch.object(opam_client, "install", side_effect=_install),
          patch.object(oracle_archives, "prepare", return_value=()),
          patch.object(oracle.guest, "initialize_repositories", side_effect=initialize),
          patch.object(oracle.guest, "install_switch") as install,
          patch.object(oracle.guest, "run", side_effect=export)):
        root = Path(scratch)
        oracle.native(root, True)
        _refuse(lambda: oracle.replay_input(root), "differs from its build receipt")
        opam_client.OPAM_HASHES["fixture"] = ("fixture", receipts.digest(root / "bin/opam"))
        source = oracle.replay_input(root)
        ensure(install.call_args.args[0] == gallina.oracle_candidate_build(gallina.ORACLE_REFRESH_OCAML),
               "the isolated build follows the Q45 candidate recipe")
        replay = root / "replay"
        replay.mkdir()
        oracle.native(replay, True, source)
        steps = install.call_args.args[0]
        ensure(str(source) in steps[1] and "--no-action" in steps[-1],
               "replay imports the actual export and restores only the compiler invariant")
        _refuse(lambda: oracle.native(replay, True, source), "independent empty")
        altered = root / "altered"
        altered.mkdir()
        payload += "\n"
        _refuse(lambda: oracle.native(altered, True, source), "re-export differs")
        ensure(not (altered / f"{switch}.sh").exists(), "a failed replay published activation")
        source.write_bytes(payload.encode())
        _refuse(lambda: oracle.replay_input(root), "differs from its build receipt")


def _projected_replay() -> None:
    switch, steps = oracle.recipe(True)
    planned: list[tuple[str, ...]] = []
    roots: list[Path] = []
    hooks: list[str] = []

    def initialize(opam: Path, log: IO[str], sources: Path, names: tuple[str, ...]
                   ) -> tuple[str, list[dict[str, str]]]:
        ensure(opam == Path(os.environ["OPAMROOT"]) and not opam.exists()
               and sources == opam.parent / "opam-repositories" and not sources.exists()
               and names == opam_client.ROCQ_REPOSITORIES, "each root needs independent metadata")
        ensure("OPAMFAKE" not in os.environ and "OPAMDRYRUN" not in os.environ,
               "ambient simulation options leaked into opam")
        if roots:
            ensure(not roots[0].parent.exists() and str(roots[0].parent) not in os.environ["PATH"],
                   "the planner must be gone before the real installation")
        roots.append(opam)
        opam.mkdir()
        return "created", opam_client.frozen_manifest(sources, names)

    def run(argv: tuple[str, ...], log: IO[str], *, declining: bool = False) -> None:
        if argv[:3] == ("opam", "option", "--global"):
            ensure(len(roots) == 2 and not declining, "hooks belong only to the real install")
            hooks.append(argv[-1])
            return
        if "--fake" in argv:
            ensure(len(roots) == 1, "only the disposable root may use --fake")
            planned.append(argv)
            return
        ensure(declining and argv[:5] == ("opam", "switch", "export", "--full", "--freeze"),
               "the planner and real switch both require full frozen exports")
        Path(argv[-1]).write_bytes(_candidate().encode())
        if len(roots) == 2:
            metadata = roots[1] / switch / ".opam-switch/packages" / f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}"
            metadata.mkdir(parents=True)
            (metadata / "opam").write_bytes(_METADATA.encode())

    with (tempfile.TemporaryDirectory() as scratch,
          patch.dict(os.environ, OPAMFAKE="true", OPAMDRYRUN="1", ORACLE_BUILD="parallel"),
          patch.object(oracle.env, "worker_jobs", return_value=1),
          patch.object(opam_client, "install", side_effect=_install),
          patch.object(oracle_archives, "prepare") as archives,
          patch.object(oracle.guest, "prepare_root", side_effect=oracle.guest.claim_root),
          patch.object(oracle.guest, "initialize_repositories", side_effect=initialize),
          patch.object(oracle.guest, "install_switch") as install,
          patch.object(oracle.guest, "run", side_effect=run)):
        root = Path(scratch)
        source = root / f"{switch}.export"
        oracle.projected_replay(root)
        ensure(planned == [(*step, "--fake") for step in steps], "planner altered the candidate recipe")
        archives.assert_called_once_with(roots[1] / "download-cache", root / "replay/opam-repositories")
        ensure(install.call_count == 1 and install.call_args.args[0] == oracle.recipe(True, source)[1],
               "the replay must perform a real empty-switch import")
        ensure((root / f"replay/{switch}.json").is_file() and not (root / f"{switch}.json").exists(),
               "only the real import may publish an installation receipt")
        record = json.loads((root / f"replay/{switch}.json").read_bytes())
        ensure(record["jobs"] == 1 and record["makefile_sha256"] == receipts.digest(oracle.MAKEFILE),
               "missing replay build settings")
        ensure(hooks == [f"wrap-{phase}-commands{op}={oracle.BUILD_HOOK}" for phase, op in
                         (("build", "+"), ("install", "+"), ("install", "-"), ("build", "-"))]
               and f'name = "rocq-certirocq" & version = "{gallina.CERTIROCQ_VERSION}"' in oracle.BUILD_HOOK,
               "apply the performance settings only to the selected package and remove both hooks")
        _refuse(lambda: oracle.projected_replay(root), "fresh input")
        failed = root / "failed"
        failed.mkdir()
        roots.clear()
        with patch.object(oracle.guest, "run", side_effect=ValueError("resolver failed")):
            _refuse(lambda: oracle.projected_replay(failed), "resolver failed")
        ensure(not roots[0].parent.exists() and install.call_count == 1, "failed plan reached the real import")
        roots.clear()
        retry = root / "retry"
        retry.mkdir()
        install.side_effect = ValueError("installation failed")
        _refuse(lambda: oracle.projected_replay(retry), "installation failed")
        ensure(hooks[4:] == hooks[:4] and not (retry / f"replay/{switch}.json").exists(),
               "a failed installation must remove its hooks and publish no receipt")


def _archive_recovery() -> None:
    def archive(directory: str) -> bytes:
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:") as tar:
            data = b"payload WasmCert-Rocq-2.2.0/ stays unchanged"
            entry = tarfile.TarInfo(directory + "/test.v")
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
        return gzip.compress(output.getvalue())

    renamed = archive("WasmCert-Rocq-2.2.0")
    restored = oracle_archives._restore_prefix(renamed)
    with tarfile.open(fileobj=io.BytesIO(restored), mode="r:") as tar:
        ensure(tar.getnames() == ["WasmCert-Coq-2.2.0/test.v"], "restore the Git archive prefix")
        stream = tar.extractfile(tar.getmembers()[0])
        ensure(stream is not None and stream.read() == b"payload WasmCert-Rocq-2.2.0/ stays unchanged",
               "only header bytes may change")
    _refuse(lambda: oracle_archives._restore_prefix(archive("other")), "unexpected WasmCert")
    parser, module = b"parser", b"verified release"

    def download(url: str, target: Path, expected: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        if "opam.ocaml.org" in url:
            ensure(url.endswith(hashlib.sha512(parser).hexdigest()), "mirror must use the frozen digest")
            target.write_bytes(parser)
        elif "api.opensuse.org" in url:
            target.write_bytes(b"Flocq")
        else:
            target.write_bytes(renamed)

    with (tempfile.TemporaryDirectory() as scratch, patch.object(receipts, "download", side_effect=download),
          patch.object(oracle_archives.subprocess, "run") as compress):
        root = Path(scratch)
        cache = root / "cache"
        for family, digest in (
            ("default/packages/menhir/menhir.20260209", "sha512=" + hashlib.sha512(parser).hexdigest()),
            ("rocq-released/packages/coq-flocq/coq-flocq.4.2.2", "sha512=" + hashlib.sha512(b"Flocq").hexdigest()),
            ("rocq-released/packages/coq-wasm/coq-wasm.2.2.0", "sha256=" + receipts.digest_bytes(module)),
        ):
            path = root / family / "opam"
            path.parent.mkdir(parents=True)
            path.write_text(f'checksum: "{digest}"\n', encoding="utf-8")
        compress.return_value = subprocess.CompletedProcess([], 0, stdout=b"changed")
        _refuse(lambda: oracle_archives.prepare(cache, root), "restored WasmCert")
        compress.return_value = subprocess.CompletedProcess([], 0, stdout=module)
        _, _, published = oracle_archives.prepare(cache, root)
        ensure(published.read_bytes() == module, "publish the byte-exact original")
        with patch.object(receipts, "download", side_effect=lambda url, target, expected: target.write_bytes(b"drift")):
            _refuse(lambda: opam_client.prepare_menhir(cache, root), "cached Menhir")
        published.write_bytes(b"changed")
        _refuse(lambda: oracle_archives.prepare(cache, root), "cached WasmCert")


def _docker_transfer() -> None:
    def prepare(sources: Path, downloads: Path, name: str) -> None:
        (sources / name).mkdir(parents=True)
        (sources / name / "repo").write_bytes(name.encode())

    def archives(cache: Path, sources: Path) -> tuple[Path, ...]:
        path = cache / "sha256/ab/abc"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"verified")
        (cache / "unrelated").write_bytes(b"ignore")
        return (path,)

    def build(argv: tuple[str, ...], *, check: bool) -> None:
        context = argv[argv.index("--build-context") + 1].removeprefix("oracle-inputs=")
        archive = Path(context) / "inputs.tar"
        ensure(check and "--platform=linux/amd64" in argv
               and f"INPUT_SHA256={receipts.digest(archive)}" in argv, "unbound image inputs")
        ensure(argv[-1] == str(oracle.TOOLS) and argv[argv.index("-f") + 1] == str(oracle.TOOLS / "wasm-oracle/Dockerfile")
               and f"TOOLCHAIN_SWITCH={gallina.ORACLE_SWITCH}" in argv
               and f"OCAML_VERSION={gallina.ORACLE_OCAML_VERSION}" in argv, "wrong Docker switch or context")
        with tarfile.open(archive) as bundle:
            ensure(bundle.getmember("bin/opam").mode == 0o755, "the staged opam client must be executable")
            actual = {}
            for member in bundle:
                if member.isfile() and (stream := bundle.extractfile(member)) is not None:
                    ensure(member.mtime == 0 and member.uid == 0 and member.gid == 0,
                           "Docker transport depends on local file timestamps or ownership")
                    with stream:
                        actual[member.name] = stream.read()
        ensure(f"ORACLE_HOOK={oracle.BUILD_HOOK if parallel else ''}" in argv
               and f"ORACLE_JOBS={'3' if parallel else ''}" in argv, "Docker chose different build settings")
        ensure(actual == {"bin/opam": b"x86_64", "certirocq.lock": oracle.LOCK.read_bytes(),
                          **({oracle.MAKEFILE.name: oracle.MAKEFILE.read_bytes()} if parallel else {}),
                          "download-cache/sha256/ab/abc": b"verified",
                          **{f"repositories/{name}/repo": name.encode() for name in oracle.REPOSITORIES}},
               "Docker inputs differ from the reviewed client, snapshot and repositories")

    for parallel in (False, True):
        with (tempfile.TemporaryDirectory() as scratch,
              patch.dict(os.environ, ORACLE_BUILD="parallel" if parallel else "stock"),
              patch.object(oracle.env, "worker_jobs", return_value=3),
              patch.object(opam_client, "install", side_effect=_install),
              patch.object(opam_client, "prepare_frozen_repository", side_effect=prepare),
              patch.object(oracle_archives, "prepare", side_effect=archives),
              patch.object(oracle.subprocess, "run", side_effect=build) as docker):
            oracle.docker(Path(scratch))
            docker.assert_called_once()


def _make_schedule() -> None:
    """Exercise the nested make jobserver, extraction ordering and package-local C objects."""
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        theories = root / "theories"
        plugin = root / "bootstrap/certirocqc"
        theories.mkdir()
        plugin.mkdir(parents=True)
        (root / "Makefile").write_bytes(
            b".PHONY: bootstrap\nall:\n\t@$(MAKE) -C theories\n"
            b"bootstrap:\n\t@$(MAKE) -C bootstrap all\n"
            b"install:\n\t@echo outer=$(filter -j%,$(MAKEFLAGS))\n")
        (theories / "Makefile").write_bytes(
            b"all: ExtractionVanilla/extraction.vo Extraction/extraction.vo\n"
            b"\t@echo proofs=$(filter -j%,$(MAKEFLAGS))\n"
            b"Extraction/extraction.vo:\n\t@touch extracted\n"
            b'ExtractionVanilla/extraction.vo:\n\t@test "$|" = Extraction/extraction.vo && test -f extracted\n')
        (plugin.parent / "Makefile").write_bytes(b"all:\n\t@echo plugins=$(filter -j%,$(MAKEFLAGS))\n")

        def make(cwd: Path, goal: str, jobs: int = 3) -> str:
            environment = {**os.environ, "MAKEFILES": str(oracle.MAKEFILE), "ORACLE_JOBS": str(jobs),
                           "MAKEFLAGS": "", "MAKELEVEL": "0", "CCACHE_DIR": str(root / "outside")}
            return subprocess.run(["make", "-s", goal], cwd=cwd, env=environment, check=True,
                                  text=True, stdout=subprocess.PIPE, timeout=30).stdout.strip()

        ensure(make(root, "all") == "proofs=-j3" and make(root, "bootstrap") == "plugins=-j2"
               and make(root, "bootstrap", 1) == "plugins=" and make(root, "install") == "outer=",
               "the dependency graph, bootstrap pair and serial install need distinct job limits")
        (plugin / "Makefile").write_bytes(
            b"CCOMPILER := clang\nCCOMPCOMPILER := $(CCOMPILER)\nall:\n"
            b"\t@$(CCOMPCOMPILER) -std=c17 -O2 -g -c example.c -o example.o\n"
            b"\t@ccache --print-stats\n")
        header = plugin / "value.h"
        header.write_bytes(b"#define VALUE 1\n")
        (plugin / "example.c").write_bytes(b'#include "value.h"\nint example(void) { return VALUE; }\n')
        make(plugin, "all")
        original = (plugin / "example.o").read_bytes()
        (plugin / "example.o").unlink()
        ensure("preprocessed_cache_hit\t1" in make(plugin, "all")
               and (plugin / "example.o").read_bytes() == original, "identical generated C missed")
        header.write_bytes(b"#define VALUE 2\n")
        ensure("cache_miss\t2" in make(plugin, "all") and (plugin / "example.o").read_bytes() != original
               and not (root / "outside").exists(), "stale header or a cache shared outside the build")


def cases() -> list[Case]:
    return [Case("qualified lock and candidate provenance stay separate", _boundaries),
            Case("restore only byte-exact frozen archives", _archive_recovery),
            Case("candidate clean import compares full exports", _private_replay),
            Case("disposable opam resolution precedes a separate real import", _projected_replay),
            Case("Docker receives the authenticated amd64 bundle", _docker_transfer),
            Case("GNU make schedules independent work and rechecks C inputs", _make_schedule,
                 lane="toolchain", slow=True)]
