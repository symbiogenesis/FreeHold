# SPDX-License-Identifier: Apache-2.0
"""Authenticated archive contents govern offline model dependency reuse."""

import gzip
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import IO
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import model_corpus
from vos import model_dependencies as dependencies


def _archive(name: str, *, bad: str = "") -> bytes:
    contents = io.BytesIO()
    with tarfile.open(fileobj=contents, mode="w:gz") as bundle:
        if name == "riscv-tests":
            root = tarfile.TarInfo(".")
            root.type = tarfile.DIRTYPE
            bundle.addfile(root)
        entry = tarfile.TarInfo(f"{name}/include/header.h" if name != "riscv-tests"
                                else "rv64ui-p-add")
        entry.mode = 0o644
        data = b"original dependency bytes\n"
        entry.size = len(data)
        if bad == "escape":
            entry.name = "../outside"
        elif bad == "absolute":
            entry.name = "/outside"
        elif bad == "backslash":
            entry.name = "root\\outside"
        elif bad == "symlink":
            entry.type = tarfile.SYMTYPE
            entry.linkname = "outside"
        elif bad == "hardlink":
            entry.type = tarfile.LNKTYPE
            entry.linkname = "outside"
        elif bad == "fifo":
            entry.type = tarfile.FIFOTYPE
        bundle.addfile(entry, io.BytesIO(data) if entry.isfile() else None)
        if bad == "duplicate":
            bundle.addfile(entry, io.BytesIO(data))
        if bad in {"directory-alias", "alias-escape", "alias-cycle"}:
            alias = tarfile.TarInfo(f"{name}/compat/include")
            alias.type = tarfile.SYMTYPE
            alias.linkname = {"directory-alias": "../include", "alias-escape": "../../outside",
                              "alias-cycle": "include"}[bad]
            bundle.addfile(alias)
    return contents.getvalue()


def _fixture(root: Path, *, alias: bool = False) -> tuple[Path, Path, dict[str, bytes]]:
    model = root / "model"
    assets = {name: _archive(name) for name in ("cli11", "jsoncons", "asio", "riscv-tests")}
    if alias:
        assets["asio"] = _archive("asio", bad="directory-alias")
    for directory, algorithm in (("CLI11", "SHA256"), ("jsoncons", "SHA3_256"),
                                  ("asio", "SHA3_256")):
        name = directory.lower()
        declaration = model / "dependencies" / directory / "CMakeLists.txt"
        declaration.parent.mkdir(parents=True)
        digest = hashlib.new(algorithm.lower(), assets[name]).hexdigest()
        declaration.write_text(f"FetchContent_Declare({name}\n"
            f"  URL https://example.invalid/{name}.tar.gz\n"
            f"  URL_HASH {algorithm}={digest}\n)\n", encoding="utf-8")
    (model / "test").mkdir()
    digest = hashlib.sha256(assets["riscv-tests"]).hexdigest()
    (model / "test/CMakeLists.txt").write_text(
        'set(TEST_DOWNLOAD_URL "https://example.invalid/tests" CACHE STRING "Test base")\n'
        'set(TEST_DOWNLOAD_VERSION "2026-08-20" CACHE STRING "Test version")\n'
        f'set(TEST_DOWNLOAD_SHA256_2026-08-20_riscv-tests "{digest}")\n', encoding="utf-8")
    return model, root / "native/build", assets


def _download(assets: dict[str, bytes], dependency: dependencies.Dependency, archive: Path) -> None:
    archive.write_bytes(assets[dependency.name])


def _prepared(root: Path) -> tuple[Path, Path, dict[str, bytes], list[str]]:
    model, build, assets = _fixture(root)
    with patch.object(dependencies, "_download", side_effect=lambda item, path: _download(assets, item, path)):
        arguments = dependencies.prepare(model, build)
    return model, build, assets, arguments


def _refuses(model: Path, build: Path, message: str) -> None:
    with patch.object(dependencies, "_download", side_effect=AssertionError("offline fetched")):
        try:
            dependencies.prepare(model, build, offline=True)
        except OSError, ValueError, tarfile.TarError:
            return
    raise AssertionError(message)


def _round_trip() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-model-dependencies-") as name:
        model, build, _, arguments = _prepared(Path(name))
        with patch.object(dependencies, "_download", side_effect=AssertionError("warm build fetched")):
            ensure(dependencies.prepare(model, build, offline=True) == arguments,
                   "verified offline inputs changed their configure arguments")
        ensure("-DFETCHCONTENT_FULLY_DISCONNECTED=ON" in arguments
               and "-DVOS_MODEL_OFFLINE=ON" in arguments and "-DENABLE_RISCV_TESTS=TRUE" in arguments,
               "configuration was not disconnected from acquisition")
        ensure(sum(argument.startswith("-DFETCHCONTENT_SOURCE_DIR_") for argument in arguments) == 3,
               "not every source dependency has a verified override")
        pinned = model_corpus.pinned_suite(build, model)
        ensure("rv64ui-p-add" in pinned.files, "acquired test suite does not use the corpus owner")
        source = Path(next(argument.split("=", 1)[1] for argument in arguments
                           if argument.startswith("-DFETCHCONTENT_SOURCE_DIR_CLI11=")))
        source.rename(Path(name) / "previous-derived-source")
        fresh = build.parent / "focused" / "build"
        with patch.object(dependencies, "_download", side_effect=AssertionError("offline fetched")):
            ensure(dependencies.prepare(model, fresh, offline=True,
                                         cache_root=build.parent / "model-dependencies") == arguments,
                   "fresh offline outputs must materialize from the shared authenticated cache")
        ensure(source.is_dir() and "rv64ui-p-add" in model_corpus.pinned_suite(fresh, model).files,
               "offline preparation must recreate absent derived trees without fetching")


def _without_debugger() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-no-gdb-") as name:
        model, build, assets = _fixture(Path(name))
        del assets["asio"]
        with patch.object(dependencies, "_download", side_effect=lambda item, path: _download(assets, item, path)):
            arguments = dependencies.prepare(model, build, gdb=False)
        ensure("-DVOS_MODEL_GDB=OFF" in arguments and not any("ASIO" in arg for arg in arguments),
               "debugger-free preparation selected Asio")
        ensure(arguments == dependencies.prepare(model, build, offline=True, gdb=False),
               "debugger-free offline input selection changed")
        _refuses(model, build, "the debugger build reused an incomplete dependency set")


def _without_sweep() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-no-sweep-") as name:
        model, build, assets = _fixture(Path(name))
        del assets["riscv-tests"]
        with patch.object(dependencies, "_download", side_effect=lambda item, path: _download(assets, item, path)):
            arguments = dependencies.prepare(model, build, riscv_tests=False)
        ensure("-DENABLE_RISCV_TESTS=FALSE" in arguments and "-DVOS_MODEL_GDB=ON" in arguments
               and not (build / "test").exists(), "focused preparation selected the sweep or lost GDB")
        with patch.object(dependencies, "_download", side_effect=AssertionError("offline fetched")):
            fresh = build.parent / "focused"
            ensure(arguments == dependencies.prepare(model, fresh, offline=True, riscv_tests=False),
                   "fresh offline simulator required the sweep archive")
        _refuses(model, build, "the full build accepted a missing sweep archive")


def _offline_refusals() -> None:
    for defect in ("archive-missing", "archive-changed", "source-changed",
                   "coordinated-manifest", "extra-file", "extra-directory", "suite-changed"):
        with tempfile.TemporaryDirectory(prefix="vos-offline-dependency-") as name:
            root = Path(name)
            model, build, _, arguments = _prepared(root)
            home = build.parent / "model-dependencies"
            archive = next(home.glob("cli11-*.tar.gz"))
            source_arg = next(arg for arg in arguments if arg.startswith("-DFETCHCONTENT_SOURCE_DIR_CLI11="))
            source = Path(source_arg.split("=", 1)[1])
            header = source / "include/header.h"
            if defect == "archive-missing":
                archive.unlink()
            elif defect == "archive-changed":
                archive.write_bytes(b"not the pinned archive")
            elif defect in {"source-changed", "coordinated-manifest"}:
                before = header.stat()
                header.write_bytes(b"substituted source\n")
                os.utime(header, ns=(before.st_atime_ns, before.st_mtime_ns))
                if defect == "coordinated-manifest":
                    model_corpus.corpus_manifest(source).write_bytes(
                        model_corpus.corpus_listing(source, hashlib.sha256(archive.read_bytes()).hexdigest()))
            elif defect == "extra-file":
                (source / "unexpected").write_bytes(b"extra source")
            elif defect == "extra-directory":
                (source / "unexpected").mkdir()
            else:
                (build / "test/2026-08-20/riscv-tests/rv64ui-p-add").write_bytes(b"changed test")
            kept = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            _refuses(model, build, f"offline {defect} input was accepted")
            ensure(all(path.is_file() and path.read_bytes() == value for path, value in kept.items()),
                   "offline refusal changed or deleted an existing input")


def _unsafe_archives() -> None:
    for defect in ("escape", "absolute", "backslash", "symlink", "hardlink", "fifo", "duplicate",
                   "alias-escape", "alias-cycle"):
        with tempfile.TemporaryDirectory(prefix="vos-dependency-archive-") as name:
            root = Path(name)
            model, build, assets = _fixture(root)
            assets["cli11"] = _archive("cli11", bad=defect)
            owner = model / "dependencies/CLI11/CMakeLists.txt"
            text = owner.read_text(encoding="utf-8")
            before = hashlib.sha256(_archive("cli11")).hexdigest()
            owner.write_text(text.replace(before, hashlib.sha256(assets["cli11"]).hexdigest()),
                             encoding="utf-8")
            with patch.object(dependencies, "_download", side_effect=lambda item, path, _assets=assets: _download(_assets, item, path)):
                try:
                    dependencies.prepare(model, build)
                except OSError, ValueError, tarfile.TarError:
                    ensure(not (root / "outside").exists(), "unsafe archive escaped materialization")
                    continue
            raise AssertionError(f"unsafe {defect} archive was accepted")


def _directory_aliases() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-dependency-alias-") as name:
        model, build, assets = _fixture(Path(name), alias=True)
        with patch.object(dependencies, "_download", side_effect=lambda item, path: _download(assets, item, path)):
            arguments = dependencies.prepare(model, build)
        source = Path(next(arg.split("=", 1)[1] for arg in arguments
                           if arg.startswith("-DFETCHCONTENT_SOURCE_DIR_ASIO=")))
        alias = source / "compat/include"
        ensure(alias.is_dir() and not alias.is_symlink(), "archive alias retained filesystem link authority")
        ensure((alias / "header.h").read_bytes() == (source / "include/header.h").read_bytes(),
               "archive directory alias lost its authenticated contents")
        dependencies.prepare(model, build, offline=True)
        for limit in (1, 40):
            with patch.object(dependencies, "_MAX_BYTES", limit):
                _refuses(model, build, "alias expansion escaped the materialization byte budget")


def _linker_scripts() -> None:
    def suite(alias: str, link: str, *, missing: bool = False) -> bytes:
        contents = io.BytesIO()
        with tarfile.open(fileobj=contents, mode="w:gz") as bundle:
            entry = tarfile.TarInfo(alias)
            entry.type = tarfile.SYMTYPE
            entry.linkname = link
            bundle.addfile(entry)
            if not missing:
                script = tarfile.TarInfo("./src/env/p/link.ld")
                script.size = 4
                bundle.addfile(script, io.BytesIO(b"text"))
        return contents.getvalue()

    with tempfile.TemporaryDirectory(prefix="vos-test-scripts-") as name:
        root = Path(name)
        archive = root / "suite.tar.gz"
        target = root / "riscv-tests"
        alias = "src/env/pm/link.ld"

        def extract(data: bytes) -> None:
            archive.write_bytes(data)
            pin = dependencies.Dependency("riscv-tests", "", "sha256",
                                          hashlib.sha256(data).hexdigest(), False)
            dependencies._materialize(archive, pin, target)

        for bad in (suite("rv64ui-p-add", "../p/link.ld"), suite(alias, "/src/env/p/link.ld"),
                    suite(alias, "../v/link.ld"), suite(alias, "../p/link.ld", missing=True)):
            try:
                extract(bad)
            except ValueError:
                ensure(not target.exists(), "invalid link published a test suite")
                continue
            raise AssertionError("unexpected RISC-V test link accepted")

        data = suite("./" + alias, "../p/link.ld")
        extract(data)
        copy = target / alias
        ensure(copy.read_bytes() == b"text" and not copy.is_symlink(),
               "test linker script alias did not become a regular file")
        extract(data)
        copy.write_bytes(b"edit")
        ensure((target / "src/env/p/link.ld").read_bytes() == b"text",
               "linker script copy shares its target's identity")
        try:
            extract(data)
        except ValueError:
            return
        raise AssertionError("changed linker script copy passed offline verification")


def _population_archive(files: list[tuple[str, bytes]]) -> bytes:
    contents = io.BytesIO()
    with tarfile.open(fileobj=contents, mode="w:gz") as bundle:
        for name, data in files:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            bundle.addfile(entry, io.BytesIO(data))
    return contents.getvalue()


def _forward_population() -> None:
    files = [("root/include/a.h", b"a" * 513),
             ("root/include/" + "b" * 110 + ".h", b"b" * 1024),
             ("root/empty", b"")]
    archive = _population_archive(files)
    dependency = dependencies.Dependency("fixture", "https://example.invalid/fixture",
                                         "sha256", hashlib.sha256(archive).hexdigest(), True)
    positions: list[int] = []
    original = dependencies._stream_digest
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        def observe(stream: IO[bytes], algorithm: str) -> str:
            positions.append(bundle.fileobj.tell())
            return original(stream, algorithm)

        with patch.object(dependencies, "_stream_digest", observe):
            population = dependencies._population(bundle, dependency)
        ensure(positions == [member.offset_data for member in population.members],
               "population hashing must consume each member at its forward data offset, "
               "without restarting gzip decompression after the header walk")
        ensure(population.prefix == "root" and population.directories == {"include"}
               and population.files == {name.removeprefix("root/"): hashlib.sha256(data).hexdigest()
                                        for name, data in files},
               "the forward read must bind all member bytes, including long names and empty files")
        ensure(population.aliases == {}, "ordinary files must not become aliases")


def _population_failure_order() -> None:
    first = ("root/a", b"a")
    for entries, message in (([first, ("other/b", b"b")], "archive has no unique source root"),
                             ([first, first], "fixture unreadable data"),
                             ([("root", b"x")], "source root is not a directory")):
        archive = _population_archive(entries)
        dependency = dependencies.Dependency("fixture", "https://example.invalid/fixture",
                                             "sha256", hashlib.sha256(archive).hexdigest(), True)
        with (tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle,
              patch.object(dependencies, "_stream_digest", side_effect=OSError("fixture unreadable data"))):
            try:
                dependencies._population(bundle, dependency)
            except (OSError, ValueError) as err:
                ensure(message in str(err), f"population reported the wrong failure: {err}")
            else:
                raise AssertionError("the population accepted an unreadable or inconsistent archive")


def _population_truncation() -> None:
    archive = _population_archive([("root/a", b"a" * 1024)])
    tar = gzip.decompress(archive)
    for malformed, kind, message in (
            (gzip.compress(tar[:1]), tarfile.ReadError, "truncated header"),
            (gzip.compress(tar[:600]), tarfile.ReadError, "unexpected end of data"),
            (archive[:len(archive) // 2], EOFError,
             "Compressed file ended before the end-of-stream marker was reached")):
        dependency = dependencies.Dependency("fixture", "https://example.invalid/fixture",
                                             "sha256", hashlib.sha256(malformed).hexdigest(), True)
        try:
            with tarfile.open(fileobj=io.BytesIO(malformed), mode="r:gz") as bundle:
                dependencies._population(bundle, dependency)
        except (tarfile.ReadError, EOFError) as err:
            ensure(type(err) is kind and str(err) == message,
                   f"truncation reported the wrong failure: {err}")
        else:
            raise AssertionError("the population accepted a truncated archive")


def _declaration_ownership() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-dependency-owners-") as name:
        model, _, _ = _fixture(Path(name))
        owner = model / "dependencies/CLI11/CMakeLists.txt"
        original = owner.read_text(encoding="utf-8")
        for changed in ("", original + original, original.replace("SHA256=", "SHA256=invalid"),
                        original.replace("https://", "http://")):
            owner.write_text(changed, encoding="utf-8")
            try:
                dependencies.dependencies(model)
            except ValueError:
                continue
            raise AssertionError("unreadable or ambiguous dependency pin accepted")


def _cmake_offline_refusal() -> None:
    executable = shutil.which("cmake")
    if executable is None:
        ensure(os.environ.get("GITHUB_ACTIONS") != "true", "hosted offline CMake control requires CMake")
        return
    owner = (TOOLS.parent / "model/test/CMakeLists.txt").read_text(encoding="utf-8")
    prefix = owner.split("function(setup_vector_test", 1)[0]
    for populated in (False, True):
        with tempfile.TemporaryDirectory(prefix="vos-offline-cmake-") as name:
            root = Path(name)
            suite = root / "riscv-tests"
            if populated:
                suite.mkdir()
                (suite / "retained").write_bytes(b"preserve me")
            script = root / "control.cmake"
            script.write_text(prefix + '\ndownload_riscv_tests("' + root.as_posix()
                              + '" "riscv-tests" "https://example.invalid/no-download")\n', encoding="utf-8")
            result = subprocess.run([executable, "-DVOS_MODEL_OFFLINE=ON", "-P", str(script)],
                                    cwd=root, capture_output=True, text=True, check=False, timeout=15)
            ensure(result.returncode != 0 and "Offline riscv-tests input" in result.stderr,
                   f"offline CMake did not refuse before download: {result.stderr}")
            ensure(not populated or (suite / "retained").read_bytes() == b"preserve me",
                   "offline CMake deleted an unverified suite")


def cases() -> list[Case]:
    return [Case("verified acquisition supports a fully offline configure", _round_trip),
            Case("a debugger-free build omits Asio only", _without_debugger),
            Case("only focused builds can prepare offline without the sweep archive", _without_sweep),
            Case("offline archive and population substitutions refuse without repair", _offline_refusals),
            Case("dependency extraction rejects unsafe archive members", _unsafe_archives),
            Case("internal directory aliases become bounded ordinary copies", _directory_aliases),
            Case("only known test linker scripts become verified file copies", _linker_scripts),
            Case("archive member hashes consume one forward gzip traversal", _forward_population),
            Case("population read failures retain the original refusal order", _population_failure_order),
            Case("truncated headers, payloads and compressed streams refuse", _population_truncation),
            Case("CMake declarations remain the sole dependency pin owners", _declaration_ownership),
            Case("offline CMake refuses missing and invalid suites without deleting", _cmake_offline_refusal)]
