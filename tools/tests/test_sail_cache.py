# SPDX-License-Identifier: Apache-2.0
"""Content-addressed caching for Sail C++ and .smt2 emission stays fail-closed across trees."""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import tempfile
from collections.abc import Generator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType
from typing import Protocol, cast
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure


class _CppRunner(Protocol):
    subprocess: ModuleType
    shutil: ModuleType

    def main(self, argv: list[str] | None = None) -> int: ...


class _SmtRunner(Protocol):
    subprocess: ModuleType
    shutil: ModuleType

    def main(self, argv: list[str] | None = None) -> int: ...


def _load_module(name: str, rel: str) -> object:
    path = TOOLS.parent / rel
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_quiet(mod: _CppRunner | _SmtRunner, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = mod.main(argv)
    return rc, out.getvalue(), err.getvalue()


class _LaneTree:
    def __init__(self, root: Path, name: str, sail_bin: Path, sail_share: Path, z3_bin: Path) -> None:
        self.work_dir = root / "worktrees" / name / "model" / "model"
        self.build_dir = root / "builds" / name
        self.work_dir.mkdir(parents=True)
        self.build_dir.mkdir(parents=True)
        self.sail_bin = sail_bin
        self.sail_share = sail_share
        self.z3_bin = z3_bin
        self.project = self.work_dir / "riscv.sail_project"
        self.sub_dir = self.work_dir / "sub"
        self.sub_dir.mkdir(parents=True)
        self.source = self.sub_dir / "main.sail"
        self.config = self.build_dir / "config.json"
        self.project.write_text("sub/main.sail\n", encoding="utf-8")
        self.source.write_text("function f() -> int = 1\n", encoding="utf-8")
        self.config.write_text('{"x": 1}\n', encoding="utf-8")
        self.out_prefix = self.build_dir / "sail_riscv_model"
        self.schema = self.build_dir / "sail_riscv_config_schema.json"
        self.memo = self.build_dir / "sail_smt_cache"
        self.stamp = self.build_dir / "smt.emit.json"
        self.smt_prefix = self.build_dir / "model"

    def cpp_argv(self, cache_dir: Path, *, loader: str = "loader-1") -> list[str]:
        return [
            "--sail", str(self.sail_bin),
            "--work-dir", str(self.work_dir),
            "--project-file", str(self.project),
            "--loader-identity", loader,
            "--out-prefix", str(self.out_prefix),
            "--schema", str(self.schema),
            "--cache-dir", str(cache_dir),
            "--",
            "--strict-var",
            "--memo-z3-path", str(self.memo),
            "-o", str(self.out_prefix),
            "--output-schema", str(self.schema),
            str(self.project),
        ]

    def smt_argv(self, cache_dir: Path) -> list[str]:
        return [
            "--sail", str(self.sail_bin),
            "--z3", str(self.z3_bin),
            "--stamp", str(self.stamp),
            "--out-prefix", str(self.smt_prefix),
            "--work-dir", str(self.work_dir),
            "--project-file", str(self.project),
            "--config", str(self.config),
            "--cache-dir", str(cache_dir),
            "--",
            "--strict-var",
            "--memo-z3-path", str(self.memo),
            "--smt",
            "-o", str(self.smt_prefix),
            "--config", str(self.config),
            str(self.project),
        ]


@contextmanager
def _fixture_pair() -> Generator[
    tuple[Path, Path, _LaneTree, _LaneTree, dict[str, int], list[Path], _CppRunner, _SmtRunner]
]:
    with tempfile.TemporaryDirectory(prefix="vos-sail-cache-") as td:
        root = Path(td)
        opam = root / "opam"
        bin_dir = opam / "bin"
        sail_share = opam / "share" / "sail"
        lib_dir = sail_share / "lib"
        plugin_dir = opam / "share" / "libsail" / "plugins"
        for d in (bin_dir, lib_dir, plugin_dir):
            d.mkdir(parents=True)
        sail_bin = bin_dir / "sail"
        z3_bin = bin_dir / "z3"
        sail_bin.write_bytes(b"sail")
        z3_bin.write_bytes(b"z3")
        (lib_dir / "core.sail").write_text("val id : int -> int\n", encoding="utf-8")
        (plugin_dir / "c.cmxs").write_bytes(b"plugin")
        cache_dir = root / "shared-cache"
        lane_a = _LaneTree(root, "lane-a", sail_bin, sail_share, z3_bin)
        lane_b = _LaneTree(root, "lane-b", sail_bin, sail_share, z3_bin)
        calls = {"cpp": 0, "smt": 0, "z3": 0}
        mutate_during_emit: list[Path] = []

        def fake_run(argv: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
            exe = Path(argv[0])
            if exe == sail_bin:
                if argv[1:] == ["--dir"]:
                    return subprocess.CompletedProcess(argv, 0, f"{sail_share}\n", "")
                if "--smt" in argv:
                    calls["smt"] += 1
                    out = Path(argv[argv.index("-o") + 1])
                    Path(f"{out}_prop.smt2").write_text("(check-sat)\n", encoding="utf-8")
                else:
                    calls["cpp"] += 1
                    out = Path(argv[argv.index("-o") + 1])
                    schema = Path(argv[argv.index("--output-schema") + 1])
                    Path(f"{out}.cpp").write_text("// generated cpp\n", encoding="utf-8")
                    Path(f"{out}.h").write_text("// generated h\n", encoding="utf-8")
                    schema.write_text('{"type": "object"}\n', encoding="utf-8")
                if mutate_during_emit:
                    target = mutate_during_emit.pop()
                    target.write_text("// drifted during emit\n", encoding="utf-8")
                return subprocess.CompletedProcess(argv, 0, "", "")
            if exe == z3_bin:
                calls["z3"] += 1
                return subprocess.CompletedProcess(argv, 0, "unsat\n", "")
            raise AssertionError(f"unexpected argv: {argv}")

        cpp_mod = cast("_CppRunner", _load_module("run_sail_cached_under_test", "model/model/run_sail_cached.py"))
        smt_mod = cast("_SmtRunner", _load_module("run_smt_properties_under_test", "model/model/run_smt_properties.py"))
        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in {"SAIL_NO_PLUGINS", "SAIL_PLUGIN_DIR", "SAIL_DIR", "DUNE_DIR_LOCATIONS", "VOS_SAIL_CACHE_DIR"}
        }
        with (
            patch.dict(os.environ, clean_env, clear=True),
            patch.object(cpp_mod.subprocess, "run", side_effect=fake_run),
            patch.object(cpp_mod.shutil, "which", return_value=None),
            patch.object(smt_mod.subprocess, "run", side_effect=fake_run),
            patch.object(smt_mod.shutil, "which", return_value=None),
        ):
            yield root, cache_dir, lane_a, lane_b, calls, mutate_during_emit, cpp_mod, smt_mod


def _cross_worktree_cpp_cache() -> None:
    with _fixture_pair() as (_, cache_dir, lane_a, lane_b, calls, mutate_during_emit, cpp_mod, _):
        rc, out, err = _run_quiet(cpp_mod, lane_a.cpp_argv(cache_dir))
        ensure(rc == 0 and err == "" and calls["cpp"] == 1 and "emitted and cached" in out,
               f"lane-a cold cpp emit failed: rc={rc} out={out!r} err={err!r}")
        rc, out, err = _run_quiet(cpp_mod, lane_b.cpp_argv(cache_dir))
        ensure(rc == 0 and err == "" and calls["cpp"] == 1 and "cache hit" in out,
               f"lane-b must hit shared cpp cache despite distinct worktree paths: rc={rc} calls={calls} out={out!r}")
        ensure(Path(f"{lane_b.out_prefix}.cpp").read_text(encoding="utf-8") == "// generated cpp\n",
               "restored C++ file mismatch")

        # Tampering the cached entry invalidates the hit and rebuilds cleanly.
        cached_cpp = next((cache_dir / "cpp").rglob("sail_riscv_model.cpp"))
        cached_cpp.write_text("// tampered\n", encoding="utf-8")
        rc, _, err = _run_quiet(cpp_mod, lane_b.cpp_argv(cache_dir))
        ensure(rc == 0 and err == "" and calls["cpp"] == 2,
               "tampered shared cache entry must rebuild rather than restore")

        # Loader identity change or source edit (even with preserved mtime) misses cleanly.
        rc, _, _ = _run_quiet(cpp_mod, lane_b.cpp_argv(cache_dir, loader="loader-2"))
        ensure(rc == 0 and calls["cpp"] == 3, "loader identity change must invalidate cache key")

        st = lane_b.source.stat()
        lane_b.source.write_text("function f() -> int = 2\n", encoding="utf-8")
        os.utime(lane_b.source, ns=(st.st_atime_ns, st.st_mtime_ns))
        rc, _, _ = _run_quiet(cpp_mod, lane_b.cpp_argv(cache_dir))
        ensure(rc == 0 and calls["cpp"] == 4, "preserved-mtime source change must miss cache")

        # Mid-emission input change refuses and writes no poisoned entry.
        entries_before = {p.name for p in (cache_dir / "cpp").iterdir()}
        lane_b.source.write_text("function f() -> int = 3\n", encoding="utf-8")
        mutate_during_emit.append(lane_b.source)
        rc, _, err = _run_quiet(cpp_mod, lane_b.cpp_argv(cache_dir))
        entries_after = {p.name for p in (cache_dir / "cpp").iterdir()}
        ensure(rc == 1 and "changed during C++ emission" in err and entries_before == entries_after,
               f"mid-emission drift must fail closed without caching: rc={rc} err={err!r}")


def _cross_worktree_smt2_cache_runs_z3_live() -> None:
    with _fixture_pair() as (_, cache_dir, lane_a, lane_b, calls, _, _, smt_mod):
        rc, _, err = _run_quiet(smt_mod, lane_a.smt_argv(cache_dir))
        ensure(rc == 0 and err == "" and calls["smt"] == 1 and calls["z3"] == 1,
               f"lane-a cold smt emit failed: rc={rc} calls={calls} err={err!r}")
        rc, out, err = _run_quiet(smt_mod, lane_b.smt_argv(cache_dir))
        ensure(rc == 0 and err == "" and calls["smt"] == 1 and calls["z3"] == 2
               and "from shared cache" in out,
               f"lane-b must reuse shared .smt2 while running Z3 live: calls={calls} out={out!r}")

        # Changing config content in lane-b must invalidate .smt2 emission.
        lane_b.config.write_text('{"x": 2}\n', encoding="utf-8")
        rc, _, _ = _run_quiet(smt_mod, lane_b.smt_argv(cache_dir))
        ensure(rc == 0 and calls["smt"] == 2 and calls["z3"] == 3,
               "config change must re-emit .smt2 and solve live")

        # Preserved-mtime edit of a .sail file loaded via riscv.sail_project must invalidate .smt2.
        st = lane_b.source.stat()
        lane_b.source.write_text("function f() -> int = 2\n", encoding="utf-8")
        os.utime(lane_b.source, ns=(st.st_atime_ns, st.st_mtime_ns))
        rc, _, _ = _run_quiet(smt_mod, lane_b.smt_argv(cache_dir))
        ensure(rc == 0 and calls["smt"] == 3 and calls["z3"] == 4,
               "preserved-mtime project-member .sail change must invalidate .smt2 cache")


def _vos_ccache_launcher_and_context_cleanup() -> None:
    launcher = TOOLS.parent / "model" / "cmake" / "vos_ccache.sh"
    with tempfile.TemporaryDirectory(prefix="vos-ccache-shim-") as td:
        root = Path(td)
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        shim = fake_bin / "ccache"
        shim.write_text(
            "#!/bin/sh\n"
            'if [ -n "${FAKE_ARGV_LOG:-}" ]; then\n'
            '    printf "%s\\n" "$@" > "$FAKE_ARGV_LOG"\n'
            "fi\n"
            'if [ -n "${FAKE_DEPFILE:-}" ]; then\n'
            '    printf "%s" "$FAKE_DEP_CONTENT" > "$FAKE_DEPFILE"\n'
            "fi\n"
            'exit "${FAKE_CCACHE_RC:-0}"\n',
            encoding="utf-8",
            newline="\n",
        )
        shim.chmod(0o755)

        src = root / "worktrees" / "lane-a" / "model"
        hdr_dir = src / "include"
        hdr_dir.mkdir(parents=True)
        parent = root / "builds" / "lane-a"
        build = parent / "verifiedos-model-fast"
        build.mkdir(parents=True)
        slink = parent / ".vos_src"
        slink.symlink_to(src)
        obj = build / "unit.o"
        dep = build / "unit.o.d"
        dep2 = build / "unit2.o.d"
        argv_log = root / "argv.log"

        base_env = {
            **os.environ,
            "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "VOS_CCACHE_SRC_ROOT": str(src),
            "VOS_CCACHE_SRC_LINK": str(slink),
            "FAKE_ARGV_LOG": str(argv_log),
        }

        env1 = {
            **base_env,
            "FAKE_DEPFILE": str(dep),
            "FAKE_DEP_CONTENT": f"{obj}: {slink}/unit.cpp ../.vos_src/include/header.hpp\n",
        }
        res1 = subprocess.run(
            [
                str(launcher), "clang++", "-std=c++20", "-I", str(hdr_dir),
                "-MD", "-MT", str(obj), "-MF", str(dep),
                "-c", str(src / "unit.cpp"), "-o", str(obj),
            ],
            cwd=build, env=env1, capture_output=True, text=True, check=False,
        )
        ensure(res1.returncode == 0, f"launcher failed on separate -MF: {res1.stderr}")
        logged_args = argv_log.read_text(encoding="utf-8")
        ensure(str(slink) in logged_args and str(src) not in logged_args,
               f"launcher did not rewrite source root args onto .vos_src:\n{logged_args}")
        dep_text1 = dep.read_text(encoding="utf-8")
        ensure(".vos_src" not in dep_text1
               and f"{src}/unit.cpp" in dep_text1
               and f"{src}/include/header.hpp" in dep_text1,
               f"depfile rewrite failed for separate -MF:\n{dep_text1}")

        env2 = {
            **base_env,
            "FAKE_DEPFILE": str(dep2),
            "FAKE_DEP_CONTENT": f"{obj}: {slink}/unit.cpp\n",
        }
        res2 = subprocess.run(
            [
                str(launcher), "clang++", f"-MF{dep2}",
                "-c", str(src / "unit.cpp"), "-o", str(obj),
            ],
            cwd=build, env=env2, capture_output=True, text=True, check=False,
        )
        ensure(res2.returncode == 0, f"launcher failed on attached -MF: {res2.stderr}")
        dep_text2 = dep2.read_text(encoding="utf-8")
        ensure(".vos_src" not in dep_text2 and f"{src}/unit.cpp" in dep_text2,
               f"depfile rewrite failed for attached -MF:\n{dep_text2}")

        env3 = {**base_env, "FAKE_CCACHE_RC": "7"}
        res3 = subprocess.run(
            [str(launcher), "clang++", "-c", str(src / "unit.cpp"), "-o", str(obj)],
            cwd=build, env=env3, capture_output=True, text=True, check=False,
        )
        ensure(res3.returncode == 7,
               f"launcher must propagate non-zero ccache exit code 7, got {res3.returncode}")

        from vos import env as vos_env
        from vos.cli import model as model_cli

        ctx_parent = root / "lane-ctx"
        ctx_build = ctx_parent / "verifiedos-model-fast"
        ctx_src = root / "src-ctx" / "model"
        ctx_src.mkdir(parents=True)
        e = vos_env.Environment(
            root=root, model=ctx_src, build_root=root, log_root=root,
            lane="ctx", cpus=1, mem_available_mib=1024, jobs=1, test_jobs=1,
        )
        ctx_link = ctx_parent / ".vos_src"

        def _enter_and_fail() -> None:
            with model_cli._ccache_build_context(e, ctx_build):
                ensure(ctx_link.is_symlink(), ".vos_src must exist during build context")
                raise RuntimeError("boom")

        caught = False
        try:
            _enter_and_fail()
        except RuntimeError:
            caught = True
        ensure(caught and not ctx_link.is_symlink() and not ctx_link.exists(),
               "_ccache_build_context must remove .vos_src on exit")


def _vos_ccache_real_cross_worktree_direct_hit() -> None:
    ccache = shutil.which("ccache")
    cxx = shutil.which("clang++") or shutil.which("g++")
    if ccache is None or cxx is None:
        raise AssertionError("Linux toolchain must provide ccache and C++ compiler")
    launcher = TOOLS.parent / "model" / "cmake" / "vos_ccache.sh"
    with tempfile.TemporaryDirectory(prefix="vos-ccache-dep-") as td:
        root = Path(td)
        ccache_dir = root / "ccache-store"
        for idx, lane in enumerate(("lane-a", "lane-b")):
            src = root / "worktrees" / lane / "model"
            hdr_dir = src / "include"
            hdr_dir.mkdir(parents=True)
            (hdr_dir / "header.hpp").write_text("static inline int val() { return 42; }\n", encoding="utf-8")
            unit = src / "unit.cpp"
            unit.write_text('#include "header.hpp"\nint fn() { return val(); }\n', encoding="utf-8")
            parent = root / "builds" / lane
            build = parent / "verifiedos-model-fast"
            build.mkdir(parents=True)
            slink = parent / ".vos_src"
            slink.symlink_to(src)
            obj = build / "unit.o"
            dep = build / "unit.o.d"
            cmd = [
                str(launcher), cxx, "-std=c++20", "-I", str(hdr_dir),
                "-MD", "-MT", str(obj), "-MF", str(dep),
                "-c", str(unit), "-o", str(obj),
            ]
            sub_env = {
                **os.environ,
                "CCACHE_DIR": str(ccache_dir),
                "CCACHE_BASEDIR": str(parent),
                "CCACHE_NOHASHDIR": "1",
                "CCACHE_SLOPPINESS": "include_file_mtime,time_macros",
                "VOS_CCACHE_SRC_ROOT": str(src),
                "VOS_CCACHE_SRC_LINK": str(slink),
            }
            res = subprocess.run(cmd, cwd=build, env=sub_env, capture_output=True, text=True, check=False)
            ensure(res.returncode == 0, f"launcher compile failed on {lane}: {res.stderr}")
            dep_text = dep.read_text(encoding="utf-8")
            ensure(".vos_src" not in dep_text and str(src) in dep_text,
                   f"depfile on {lane} kept .vos_src or omitted real source root:\n{dep_text}")
            if idx == 1:
                st = subprocess.run([ccache, "--print-stats"], env=sub_env,
                                    capture_output=True, text=True, check=True)
                hits = 0
                for line in st.stdout.splitlines():
                    if line.startswith("direct_cache_hit\t"):
                        hits = int(line.split("\t", 1)[1])
                ensure(hits >= 1, f"expected direct_cache_hit >= 1 across worktrees, got stats:\n{st.stdout}")


def cases() -> list[Case]:
    return [
        Case("shared Sail C++ emission cache hits across worktrees and fails closed", _cross_worktree_cpp_cache),
        Case("shared .smt2 emission cache hits across worktrees while solving live with Z3",
             _cross_worktree_smt2_cache_runs_z3_live),
        Case("vos_ccache.sh rewrites args and depfiles, and _ccache_build_context cleans up .vos_src",
             _vos_ccache_launcher_and_context_cleanup, lane="guest"),
        Case("vos_ccache.sh gets cross-worktree direct hits and rewrites compiler depfiles",
             _vos_ccache_real_cross_worktree_direct_hit, lane="toolchain"),
    ]
