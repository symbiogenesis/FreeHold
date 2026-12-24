# SPDX-License-Identifier: Apache-2.0
"""Copy-service comparison coverage, fail-closed syntax and native byte controls."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TextIO
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.host_c import check_c17_controls
from vos import compiler_diff as cd
from vos import copy_notification, copy_target, receipts, toolenv
from vos import copy_service as c


def generated_domains() -> None:
    config = c.configuration(TOOLS.parent)
    cases = c.generated(config)
    ensure({case.inputs[0] for case in cases} == set(range(5)), "lost comparison family")
    indices = [case for case in cases if case.inputs[0] == 0]
    ensure({case.inputs[2] for case in indices} == set(range(config.span)), "wire bases incomplete")
    ensure(any(case.inputs[1] >= config.span for case in indices), "no wrapping live window")
    notifications = [case for case in cases if case.inputs[0] == 4]
    ensure({case.inputs[8] for case in notifications} == set(range(5)), "publication step missing")
    ensure({case.inputs[1] for case in notifications} == {0, 1}, "reset owner missing")
    ensure(len([case for case in cases if case.inputs[0] == 2]) == 6 * 6 * 3 * 2, "lifecycle product incomplete")
    try:
        c.generated(c.Config(64, 2**31, 8, 1, (4096,)))
    except ValueError:
        pass
    else:
        raise AssertionError("unbounded comparison population accepted")


def answers_are_not_recomputed() -> None:
    case = c.Comparison((0, 0, 0), ("rv_occupancy (mk_ring_view 0 0)",))
    good = c.comparison_source([case], "0\n")
    bad = c.comparison_source([case], "1\n")
    ensure("Require Import RingContract CopyRingService." in good, "reference import missing")
    ensure("= 0." in good and "= 1." in bad, "C answer silently corrected")
    for text in ("", "0\n0\n", "0 1\n", "-1\n", "true\n", "1.0\n", "\u0661\n", "9999999999\n"):
        try:
            c.comparison_source([case], text)
        except ValueError:
            continue
        raise AssertionError(f"malformed C answer accepted: {text!r}")


def declaration_owns_constants() -> None:
    config = c.configuration(TOOLS.parent)
    header = c.configuration_header(config)
    ensure(f"#define VOS_COPY_CAPACITY {config.capacity}u" in header, "capacity not emitted")
    work = toolenv.environment(TOOLS.parent, sys.platform).parent / "copy-service-tests"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="declaration-", dir=work) as temporary:
        root = Path(temporary)
        (root / "interfaces").mkdir()
        original = json.loads((TOOLS.parent / "interfaces" / "ring-reference.json").read_text(encoding="utf-8"))
        for span in (config.capacity, config.capacity + 1, 2**32, True):
            original["worlds"][0]["ring"]["index_span"] = span
            (root / "interfaces" / "ring-reference.json").write_text(json.dumps(original), encoding="utf-8")
            try:
                c.configuration(root)
            except ValueError:
                continue
            raise AssertionError(f"unsafe wire span accepted: {span!r}")
        (root / "interfaces" / "ring-reference.json").write_text('{"worlds":[],"worlds":[]}', encoding="utf-8")
        try:
            c.configuration(root)
        except ValueError as error:
            ensure("duplicate" in str(error), "duplicate keys not refused at parsing boundary")
        else:
            raise AssertionError("duplicate declaration keys accepted")


def wakeup_projection() -> None:
    count, lost = copy_target.wakeup_litmus(True)
    unconstrained, counterexamples = copy_target.wakeup_litmus(False)
    ensure(count > 0 and not lost, "fenced arm/recheck loses a publication")
    ensure(unconstrained > count and bool(counterexamples), "removed Store/Load edge went undetected")
    ensure(("arm", "recheck", "publish", "exchange", "flush") in counterexamples,
           "the store-buffered lost-wakeup witness disappeared")


def native_payload_controls() -> None:
    compiler = c.c_compiler()
    ensure(compiler is not None, "native C compiler missing")
    if compiler is None:
        return
    work = toolenv.environment(TOOLS.parent, sys.platform).parent / "copy-service-tests"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-", dir=work) as temporary:
        lane = Path(temporary)
        compiled = c.build_host(TOOLS.parent, lane, compiler)
        ensure(compiled.returncode == 0, compiled.stderr)
        binary = lane / "copy-host"
        done = subprocess.run([str(binary), "controls"], capture_output=True, text=True, timeout=60, check=False)
        ensure(done.returncode == 0, done.stderr)
        ensure("fixed consumer controls" in done.stderr, "no control verdict")
        for text in ("9\n", "0 1 2\n", "2 6 0 0 0\n", "3 0 9999999999\n", "0 0 0 extra\n", "0 0 0"):
            refused = subprocess.run([str(binary)], input=text, capture_output=True, text=True, timeout=60, check=False)
            ensure(refused.returncode != 0, f"malformed harness input accepted: {text!r}")


def _restart_mutants(harness: str) -> list[tuple[str, str, str]]:
    source = (TOOLS.parent / "components/copy-service/src/copy_service.c").read_text(encoding="utf-8")
    include = '#include "copy_service.c"'
    ensure(harness.count(include) == 1, "copy restart harness lost its service")
    controls = []
    for name, original, changed, diagnostic in (
        ("old_generation", "generation != ring->generation", "generation == 0",
         "!vos_copy_submit(&ring, 1"),
        ("stale_head", "vos_copy_index_store(&ring->produced, 0);", "",
         "vos_copy_index_load(&ring.produced) == 0"),
        ("stale_arm", "vos_copy_word_store(&ring->armed, 0);", "",
         "vos_copy_word_load(&ring.armed) == 0"),
        ("stale_slot", "ring->slots[i].life.validated = 0;", "",
         "!slot->life.validated"),
        ("lost_fresh", "generation != ring->generation", "generation != ring->generation || generation == 2",
         "vos_copy_submit(&ring, 2"),
    ):
        ensure(source.count(original) == 1, f"ambiguous copy restart seed {name}")
        controls.append((name, harness.replace(include, source.replace(original, changed)), diagnostic))
    return controls


def native_restart_controls() -> None:
    clang, gcc = shutil.which("clang"), shutil.which("gcc")
    if clang is None or gcc is None:
        raise RuntimeError("copy restart controls require both native compilers")
    component = TOOLS.parent / "components/copy-service"
    work = toolenv.environment(TOOLS.parent, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="copy-restart-", dir=work) as temporary:
        lane = Path(temporary)
        (lane / "copy_service_config.h").write_text(
            c.configuration_header(c.configuration(TOOLS.parent)), encoding="utf-8", newline="\n")
        check_c17_controls(
            lane, clang, gcc, source=component / "test/restart.c",
            include_dirs=(component / "include", component / "src", lane), supporting_sources=(),
            binaries=("restart_clang", "restart_gcc"), success="copy restart: ok",
            mutants=_restart_mutants, minimum_mutants=5,
        )


def target_execution_digest() -> None:
    record = "I 0000000080000020 00B53023"
    count = 65

    def execute(argv: list[str], *, stdout: TextIO, **_: object) -> subprocess.CompletedProcess[str]:
        stdout.write("SUCCESS\n")
        stdout.writelines(f"I {order} 0000000080000020 00B53023  \n" for order in range(count))
        stdout.write("I 66 incomplete")
        return subprocess.CompletedProcess(argv, 0)

    with tempfile.TemporaryDirectory() as temporary, patch.object(subprocess, "run", execute):
        work = Path(temporary)
        observed = copy_target.execute(work / "sim", work / "profile.json", work / "image.elf", timeout=1)
    expected = hashlib.sha256("\n".join([record] * count).encode()).hexdigest()
    ensure(observed["verdict"] == "pass" and observed["records"] == count
           and observed["trace_sha256"] == expected,
           f"trace output changed the independent verdict or digest: {observed}")


def notification_fault_site() -> None:
    instruction = "I 1 0000000080000020 00B53023\n"
    ensure(copy_notification.denied_store([instruction, "T 0 28\n"], 0x80000020),
           "actual denied store was not recognized")
    for records in ([], ["T 0 28\n"], [instruction, "T 0 2\n"],
                    [instruction, "T 1 28\n"], [instruction, "T 0 28\n", "T 0 28\n"]):
        ensure(not copy_notification.denied_store(records, 0x80000020),
               "missing, wrong or repeated fault supplied notification evidence")
    ensure(not copy_notification.denied_store([instruction, "T 0 28\n"], 0x80000024),
           "capability fault at another instruction supplied notification evidence")


def target_input_binding() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "model").mkdir()
        source, model, compiler, simulator, config, build, provenance = (
            root / name for name in ("target.c", "model/core.sail", "ccomp", "simulator",
                                     "compcert.ini", "model-receipt.json", "compiler-receipt.json"))
        for path in (source, model, compiler, simulator, config, provenance):
            path.write_bytes(path.name.encode())
        record = {"schema": 1, "exit_code": 0,
                  "stages": {"configure": 0, "build": 0, "ctest": 0},
                  "identity": {"inputs": {"model/core.sail": receipts.digest(model)}},
                  "artifacts": {"c_emulator/sail_riscv_sim": receipts.digest(simulator)}}
        build.write_bytes(json.dumps(record, indent=2).replace("\n", "\r\n").encode())
        arguments = ["-conf", str(config)]
        compiler_receipts = {str(provenance): receipts.digest(provenance)}

        def input_hashes(_root: Path, *paths: str) -> dict[str, str]:
            path = model if paths == ("model",) else source
            return {path.relative_to(root).as_posix(): receipts.digest(path)}

        with patch.object(receipts, "inputs", side_effect=input_hashes):
            bound = copy_target.TargetInputs(root, (source.name,), compiler, arguments, simulator, build)
            ensure(bound.build_sha == receipts.digest(build), "receipt identity lost raw CRLF bytes")
            bound.require_unchanged("copy fixture", compiler_receipts)
            for path in (source, model, compiler, simulator, config, build, provenance):
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                expected = ("contained compiler build receipt changed during execution" if path == provenance
                            else "copy fixture inputs changed during execution")
                try:
                    bound.require_unchanged("copy fixture", compiler_receipts)
                except ValueError as error:
                    ensure(str(error) == expected, f"{path.name}: wrong drift refusal: {error}")
                else:
                    raise AssertionError(f"accepted drift in {path.name}")
                finally:
                    path.write_bytes(original)


def target_compile_unit() -> None:
    root = TOOLS.parent
    configuration = c.configuration(root)
    with tempfile.TemporaryDirectory() as temporary:
        out = Path(temporary)
        compiler = out / "ccomp"
        arguments = ["-conf", str(out / "compiler.ini")]
        stream = "    nop\n"
        preprocessed = cd.PreprocessingResult((), str(root), 0, "", out / "unit.i", "source", "preprocessed")
        result = cd.CompilationResult((), 0, "", stream, "stream", 1, preprocessed)
        with patch.object(cd, "compile_c", return_value=result) as compile_c:
            actual = copy_target.compile_unit(root, out, compiler, arguments, configuration, 13)
        compile_c.assert_called_once_with([str(compiler), *arguments, "-fverifiedos-typed", f"-I{out}",
                                           f"-I{root / 'components/copy-service/include'}"],
                                          root / "components/copy-service/test/target_unit.c", out / "compiler", 13)
        ensure(actual == (stream, preprocessed.sha256), "compiler result was rewritten")
        ensure((out / "copy_service_config.h").read_text(encoding="utf-8")
               == c.configuration_header(configuration), "typed copy header changed")
        failed = cd.CompilationResult((), 1, "fixture refusal", None, "", 0, preprocessed)
        with patch.object(cd, "compile_c", return_value=failed):
            try:
                copy_target.compile_unit(root, out, compiler, arguments, configuration, 13,
                                         stage="copy partition typed compilation")
            except ValueError as error:
                ensure(str(error) == "copy partition typed compilation failed: fixture refusal",
                       f"wrong partition compile refusal: {error}")
            else:
                raise AssertionError("copy campaign accepted failed compilation")


def cases() -> list[Case]:
    return [Case("generated comparison domains", generated_domains),
            Case("C answers remain reference equalities", answers_are_not_recomputed),
            Case("declaration owns bounded C constants", declaration_owns_constants),
            Case("wakeup Store/Load projection and negative control", wakeup_projection),
            Case("target trace records preserve the independent verdict and digest", target_execution_digest),
            Case("notification fault belongs to the exact denied store", notification_fault_site),
            Case("copy campaign revalidation refuses every independently drifted input", target_input_binding),
            Case("copy campaigns retain the shared translation unit and compiler arguments", target_compile_unit),
            Case("native atomic payload controls", native_payload_controls, lane="guest"),
            Case("interrupted publication and first fresh delivery", native_restart_controls, lane="guest")]
