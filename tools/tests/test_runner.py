# SPDX-License-Identifier: Apache-2.0
"""Behavioral runner isolation, selection and failure reporting."""

import os
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests import test_sharding
from tests.harness import Case, Lane, ensure
from vos import timings
from vos.cli import test as runner
from vos.sharding import Shard


def _selection_and_failures() -> None:
    visited: list[str] = []

    def fail() -> None:
        raise ValueError("seeded failure")

    def leave() -> None:
        raise SystemExit(3)

    cases = [
        Case("ordinary", lambda: visited.append("ordinary")),
        Case("slow", lambda: visited.append("slow"), slow=True),
        Case("guest", lambda: visited.append("guest"), lane="guest"),
        Case("failure", fail),
        Case("exit", leave),
        Case("after", lambda: visited.append("after")),
    ]
    report = runner._run_cases("sample", cases, False, frozenset({"any", "host"}))
    ensure(visited == ["ordinary", "after"], f"selection or continuation failed: {visited}")
    ensure(report.findings == 2, f"both failing cases need verdicts: {report.out}")
    ensure("failure: seeded failure" in "\n".join(report.out), "failure lost its diagnostic")
    report = runner._run_cases("sample", cases[:3], True, frozenset({"any", "guest"}))
    ensure(visited[-3:] == ["ordinary", "slow", "guest"], "slow and lane selection failed")
    ensure(report.findings == 0, "selected passing cases must pass")


def _load_errors() -> None:
    for value in (None, [], [None]):
        with patch.object(runner.importlib, "import_module",
                          return_value=SimpleNamespace(cases=lambda value=value: value)):
            ensure(isinstance(runner._load("sample"), str), "invalid cases must fail loading")
    with patch.object(runner.importlib, "import_module", side_effect=SystemExit(2)):
        ensure("SystemExit" in str(runner._load("sample")), "an import must not exit the suite")


def _failure_tracebacks() -> None:
    visited: list[str] = []

    def inner_failure() -> None:
        raise KeyError("inner failure")

    def chained() -> None:
        try:
            inner_failure()
        except KeyError as cause:
            raise RuntimeError("outer failure") from cause

    def empty_message() -> None:
        raise AssertionError

    report = runner._run_cases("sample", [Case("chained", chained),
                                         Case("empty", empty_message),
                                         Case("after", lambda: visited.append("after"))],
                               False, frozenset({"any"}))
    text = "\n".join(report.out)
    ensure(report.findings == 2 and report.cases == 3 and visited == ["after"],
           f"tracebacks must preserve one finding per failed case and continuation: {text}")
    ensure("Traceback (most recent call last):" in text
           and f'File "{__file__}", line ' in text and "in chained" in text
           and 'raise KeyError("inner failure")' in text
           and "KeyError: 'inner failure'" in text
           and "The above exception was the direct cause of the following exception:" in text
           and "RuntimeError: outer failure" in text,
           f"the case failure must retain its source location and exception chain: {text}")
    ensure("in empty_message" in text and "AssertionError" in text,
           "an exception with no message still needs its type and failing source")
    ensure(all("\n" not in line for line in report.out),
           "traceback diagnostics remain individual report lines")


def _module_load_tracebacks() -> None:
    def inner_failure() -> None:
        raise ValueError("inner import failure")

    def outer_failure() -> None:
        raise TypeError("outer import failure")

    def failed_import(name: str) -> None:
        try:
            inner_failure()
        except ValueError:
            outer_failure()

    with patch.object(runner.importlib, "import_module", side_effect=failed_import):
        loaded = runner._load("sample")
    report = runner._run_cases("sample", loaded, False, frozenset({"any"}))
    text = "\n".join(report.out)
    ensure(report.findings == 1 and report.cases == 0,
           f"one module-load exception remains one finding: {text}")
    ensure("failed to load:" in text and "Traceback (most recent call last):" in text
           and f'File "{__file__}", line ' in text and "in failed_import" in text
           and "ValueError: inner import failure" in text
           and "During handling of the above exception, another exception occurred:" in text
           and "TypeError: outer import failure" in text,
           f"a load failure must retain its source and implicit exception chain: {text}")


def _skipped_cases_are_visible() -> None:
    cases = [Case("ordinary", lambda: None),
             Case("slow", lambda: None, slow=True),
             Case("guest", lambda: None, lane="guest"),
             Case("toolchain", lambda: None, lane="toolchain"),
             Case("both", lambda: None, slow=True, lane="guest")]
    report = runner._run_cases("sample", cases, False, frozenset({"any", "host"}))
    text = "\n".join(report.out)
    ensure(report.findings == 0 and report.cases == 1 and "ok sample: 1 case(s)" in text
           and "skipped sample: 4 case(s)" in text
           and "1 lane 'guest' unavailable" in text
           and "1 lane 'toolchain' unavailable" in text
           and "1 slow (requires --slow) and lane 'guest' unavailable" in text,
           f"slow, unavailable lanes and overlapping reasons must remain visible: {text}")
    report = runner._run_cases("sample", cases[1:], False, frozenset({"any", "host"}))
    ensure(report.findings == 0 and report.cases == 0
           and report.out[0] == "ok sample: no cases selected (0 executed)",
           f"a wholly filtered module must say nothing executed: {report.out}")
    report = runner._run_cases("sample", cases, True, frozenset({"any", "host"}))
    text = "\n".join(report.out)
    ensure(report.cases == 2 and "skipped sample: 3 case(s)" in text
           and "2 lane 'guest' unavailable" in text and "requires --slow" not in text,
           f"enabling slow cases must remove only that filtering reason: {text}")


def _empty_modules_fail_before_selection() -> None:
    for shard, split in ((None, False), (Shard(1, 2), True)):
        with patch.object(runner.importlib, "import_module",
                          return_value=SimpleNamespace(INDEPENDENT_CASES=True, cases=list)):
            report = runner._run_module("sample", False, frozenset({"any"}), shard, split)
        ensure(report.findings == 1 and "empty" in "\n".join(report.out),
               f"a module declaring no checks must fail before selection: {report.out}")
    # Declared cases remain meaningful even where this invocation selects none.
    cases = [Case("slow", lambda: None, slow=True),
             Case("guest", lambda: None, lane="guest")]
    report = runner._run_cases("sample", cases, False, frozenset({"any", "host"}))
    ensure(report.findings == 0 and report.cases == 0,
           f"slow and lane filtering may legitimately select no cases: {report.out}")


def _captured_output() -> None:
    def noisy() -> None:
        print("module diagnostic")

    with patch.object(runner, "_load", return_value=[Case("noisy", noisy)]):
        report = runner._run_module("sample", False, frozenset({"any"}))
    ensure(report.out == ["ok sample: 1 case(s)"], "passing diagnostics should be quiet")

    def failure() -> None:
        noisy()
        raise ValueError("expected")

    with patch.object(runner, "_load", return_value=[Case("failure", failure)]):
        report = runner._run_module("sample", False, frozenset({"any"}))
    ensure(report.findings == 1 and report.out[-1] == "module diagnostic",
           f"failure output must travel with its module's verdict: {report.out}")


def _spawn_isolation() -> None:
    # A real spawn must import clean modules. Threads and forked workers inherit
    # this broken assertion helper and make otherwise passing modules fail.
    with patch.object(runner, "_module_names", return_value=["test_harness", "test_report"]), \
            patch("tests.harness.ensure", side_effect=AssertionError("patch leaked")):
        report = runner.run(jobs=2)
    ensure(report.findings == 0, f"test modules inherited a caller's patches: {report.out}")
    verdicts = [line for line in report.out if line.startswith("ok test_")]
    ensure(len(verdicts) == 2 and verdicts == sorted(verdicts),
           f"module reports must retain discovery order: {verdicts}")


def _empty_and_invalid() -> None:
    with patch.object(runner, "_module_names", return_value=[]):
        ensure(runner.run().findings == 1, "empty discovery must not pass")
    for jobs in (0, -1):
        try:
            runner.run(jobs=jobs)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid worker count must be refused")
        with redirect_stderr(StringIO()):
            try:
                runner.main(["--jobs", str(jobs)])
            except SystemExit as err:
                ensure(err.code == 2, "invalid --jobs needs a usage error")
            else:
                raise AssertionError("invalid --jobs must be refused")


def _blank_filter_is_refused() -> None:
    for only in ("", " ", "\t\n"):
        with patch.object(runner, "_lanes", side_effect=AssertionError("tests were launched")):
            try:
                runner.run(only=only)
            except ValueError as err:
                ensure("--only" in str(err), "an invalid filter needs a clear diagnostic")
            else:
                raise AssertionError("a blank filter must not select the complete suite")
        with redirect_stderr(StringIO()):
            try:
                runner.main(["--only", only])
            except SystemExit as err:
                ensure(err.code == 2, "blank --only needs a usage error")
            else:
                raise AssertionError("blank --only must be refused")
    ensure(runner._module_names("test_harness") == ["test_harness"],
           "a nonempty filter must still select its matching module")


def _shards_execute_the_selected_modules() -> None:
    names = ["test_harness", "test_report"]
    for index, expected in enumerate(names, 1):
        with patch.object(runner, "_module_names", return_value=names):
            report = runner.run(jobs=1, shard=Shard(index, 2))
        ensure(report.findings == 0, f"a real sharded worker failed: {report.out}")
        verdicts = [line.split(":", 1)[0] for line in report.out if line.startswith("ok test_")]
        ensure(verdicts == [f"ok {expected}"], "a shard executed the wrong modules")
    with patch.object(runner, "_module_names", return_value=names):
        ensure(runner.run(shard=Shard(1, 3)).findings == 1,
               "an empty shard population must not pass")
    try:
        runner.run(only="harness", shard=Shard(1, 2))
    except ValueError:
        pass
    else:
        raise AssertionError("a filter must not silently narrow CI shards")


def _recording(ran: list[int], position: int) -> Callable[[], None]:
    return lambda: ran.append(position)


def _declared_module(ran: list[int], declared: object = True) -> SimpleNamespace:
    """Six cases, the third guest-only and the fifth slow, so a host run without --slow
    selects positions 0, 1, 3 and 5."""
    return SimpleNamespace(INDEPENDENT_CASES=declared, cases=lambda: [
        Case(f"c{j}", _recording(ran, j), slow=j == 4, lane="guest" if j == 2 else "any")
        for j in range(6)])


def _declared_modules_share_their_cases() -> None:
    lanes: frozenset[Lane] = frozenset({"any", "host"})
    for total in (1, 3, 8):
        ran: list[int] = []
        for index in range(1, total + 1):
            before = len(ran)
            with patch.object(runner.importlib, "import_module",
                              return_value=_declared_module(ran)):
                report = runner._run_module("sample", False, lanes, Shard(index, total), split=True)
            share = [j for j in (0, 1, 3, 5) if j % total == index - 1]
            selected = f"{len(share)} case(s)" if share else "no cases selected (0 executed)"
            ensure(ran[before:] == share and report.cases == len(share) and report.out[0]
                   == f"ok sample: {selected}, this shard's share of 6",
                   f"shard {index}/{total} ran {ran[before:]}, not its share {share}, or "
                   f"reported it otherwise: {report.out}")
        ensure(sorted(ran) == [0, 1, 3, 5],
               f"across {total} shards every selected case runs exactly once: {ran}")
    # Unsharded, a declared module runs whole and reads nothing.
    ran = []
    with patch.object(runner.importlib, "import_module", return_value=_declared_module(ran)):
        report = runner._run_module("sample", False, lanes)
    ensure(ran == [0, 1, 3, 5] and report.out[0] == "ok sample: 4 case(s)",
           f"an unsharded run must be unchanged: {ran}, {report.out}")
    # A declaration the source reading missed, or one it read that the module does not
    # make, is a module error on the shard rather than a silent change of its cases.
    for declared, split, fragment in ((True, False, "does not read"),
                                      (False, True, "does not set it"),
                                      ("yes", True, "does not set it")):
        ran = []
        with patch.object(runner.importlib, "import_module",
                          return_value=_declared_module(ran, declared)):
            report = runner._run_module("sample", False, lanes, Shard(1, 2), split)
        ensure(report.findings == 1 and fragment in "\n".join(report.out) and not ran,
               f"a disagreeing declaration must fail the module ({fragment!r}): {report.out}")


def _declarations_are_read_from_the_line() -> None:
    for text, declared in (("x = 1\nINDEPENDENT_CASES = True\n", True),
                           ("    INDEPENDENT_CASES = True\n", False),
                           ("INDEPENDENT_CASES = True  # why\n", False),
                           ("INDEPENDENT_CASES: bool = True\n", False),
                           ("INDEPENDENT_CASES = False\n", False)):
        ensure((runner._DECLARED.search(text) is not None) == declared,
               f"the declaration line was misread in {text!r}")
    ensure(runner._declares("test_sharding") and runner._declares("test_checks")
           and not runner._declares("test_report") and not runner._declares("test_absent"),
           "the live modules' declarations are read from their sources")


def _shards_split_declared_modules_by_case() -> None:
    # test_sharding declares its cases independent, test_report does not: the stride
    # gives each shard one module, shard 2's being the declared one, and every shard
    # runs its share of test_sharding's cases.
    names = ["test_report", "test_sharding"]
    listed = len(test_sharding.cases())
    shared = 0
    for index in (1, 2):
        with patch.object(runner, "_module_names", return_value=names):
            report = runner.run(jobs=1, shard=Shard(index, 2))
        share = len(Shard(index, 2).share(test_sharding.cases()))
        shared += share
        whole = 1 if index == 1 else 0
        ensure(report.findings == 0
               and f"shard {index}/2: {whole} of 1 modules, and its share of the cases of 1 "
                   "more; every shard must pass" in report.out
               and f"ok test_sharding: {share} case(s), this shard's share of {listed}"
                   in report.out
               and any(line.startswith("ok test_report:") for line in report.out) == (index == 1),
               f"shard {index}/2 ran the wrong modules or cases: {report.out}")
    ensure(shared == listed, "the shards' shares must add up to the module's cases")
    # A worker holds the module to the declaration the parent read: test_report read as
    # declared fails on every shard rather than running a share it never declared.
    for index in (1, 2):
        with (patch.object(runner, "_module_names", return_value=names),
              patch.object(runner, "_declares", side_effect=lambda name: name == "test_report")):
            report = runner.run(jobs=1, shard=Shard(index, 2))
        ensure(report.findings >= 1 and any("does not set it" in line for line in report.out),
               f"a declaration the module does not make must fail shard {index}: {report.out}")


def _module_timings_stay_out_of_the_report() -> None:
    names = ["test_harness", "test_report"]
    with tempfile.TemporaryDirectory(prefix="vos-runner-units-") as td:
        path = Path(td) / "units.json"
        with patch.object(runner, "_module_names", return_value=names):
            plain = runner.run(jobs=2)
            timed = runner.run(jobs=2, record=path)
        units = timings.read(path) or []
        claimed = Path(td) / "claimed.json"
        with (patch.object(runner, "_module_names", return_value=names[1:]),
              patch.dict(runner.os.environ, {timings.ENV: str(claimed)}),
              redirect_stdout(StringIO())):
            code = runner.main(["--jobs", "1"])
            ensure(timings.ENV not in runner.os.environ,
                   "the run claims its file before any worker can inherit it")
        through_main = timings.read(claimed) or []
    ensure(plain.out == timed.out and plain.findings == timed.findings == 0,
           f"recording timings changed the report: {timed.out}")
    ensure([unit["name"] for unit in units] == names
           and all(unit["kind"] == "module" and isinstance(seconds := unit["seconds"], float)
                   and seconds >= 0 for unit in units),
           f"each module is recorded once, in report order, with its seconds: {units!r}")
    ensure(all(f"ok {unit['name']}: {unit['cases']} case(s)" in timed.out for unit in units),
           f"each module's recorded case count is the count it reported: {units!r}")
    ensure(code == 0 and [unit["name"] for unit in through_main] == names[1:],
           f"the command records to the file its environment names: {through_main!r}")


def _progress_module_fixture(name: str, slow: bool, lanes: frozenset[Lane],
                             shard: Shard | None = None,
                             split: bool = False, *,
                             native_controls: bool = False) -> runner.ModuleReport:
    def control() -> None:
        if name == "a_blocked":
            release = Path(os.environ["VOS_RUNNER_PROGRESS_FIXTURE"]) / "release"
            deadline = time.monotonic() + 20
            while not release.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            ensure(release.exists(), "fixture release did not arrive within its deadline")
        else:
            print("later module diagnostic")
            raise ValueError("later module failed")

    with patch.object(runner, "_load", return_value=[Case("fixture", control)]):
        return runner._run_module(name, slow, lanes, shard, split,
                                  native_controls=native_controls)


def _progress_survives_an_earlier_stall() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-runner-progress-") as temporary:
        root = Path(temporary)
        record = root / "units.json"
        names = ["a_blocked", "z_complete"]
        with (patch.dict(os.environ, {"VOS_RUNNER_PROGRESS_FIXTURE": temporary}),
              patch.object(runner, "_module_names", return_value=names),
              patch.object(runner, "_run_module", _progress_module_fixture),
              ThreadPoolExecutor(max_workers=1) as observer):
            result = observer.submit(runner.run, jobs=2, record=record)
            snapshot: list[timings.Unit] = []
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    snapshot = timings.read(record) or []
                    if (len(snapshot) == 2 and snapshot[0].get("status") == "running"
                            and snapshot[1].get("cases") == 1):
                        break
                    time.sleep(0.02)
                ensure(len(snapshot) == 2 and snapshot[0].get("status") == "running"
                       and snapshot[1].get("cases") == 1 and not result.done(),
                       f"a later completion must be visible while the first module runs: {snapshot}")
                output = snapshot[1].get("output")
                if not isinstance(output, list):
                    raise TypeError(f"completed failure has no retained output: {snapshot}")
                ensure(snapshot[1].get("findings") == 1
                       and "later module diagnostic" in output
                       and any("ValueError: later module failed" in str(line)
                               for line in output),
                       f"completed failure diagnostics must survive an earlier stall: {snapshot}")
            finally:
                (root / "release").write_text("release\n", encoding="utf-8")
            report = result.result(timeout=20)
        units = timings.read(record) or []
        ensure(report.findings == 1 and report.out[1:3]
               == ["ok a_blocked: 1 case(s)", "FAIL z_complete: 1 failure(s):"],
               f"completion order must not alter final report order: {report.out}")
        ensure([unit["name"] for unit in units] == names
               and all("status" not in unit for unit in units),
               f"a completed run keeps only final timings in module order: {units}")


def _progress_write_failure_keeps_verdict() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-runner-progress-failure-") as temporary:
        record = Path(temporary) / "units.json"
        record.write_text("[]\n", encoding="utf-8")
        with (patch.object(runner, "_module_names", return_value=["test_report"]),
              patch("vos.timings.atomic_path", side_effect=PermissionError("seeded refusal"))):
            report = runner.run(jobs=1, record=record)
        ensure(report.findings == 0 and record.read_text(encoding="utf-8") == "[]\n",
               "diagnostic publication failure must preserve the preceding snapshot and test verdict")


def _native_controls_select_only_slow_toolchain_cases() -> None:
    visited: list[str] = []
    cases = [Case("ordinary", lambda: visited.append("ordinary")),
             Case("toolchain", lambda: visited.append("toolchain"), lane="toolchain"),
             Case("host-slow", lambda: visited.append("host"), slow=True, lane="host"),
             Case("any-slow", lambda: visited.append("any"), slow=True),
             Case("native", lambda: visited.append("native"), slow=True, lane="toolchain")]
    report = runner._run_cases("native", cases, False, frozenset({"any", "toolchain"}),
                               native_controls=True)
    ensure(report.findings == 0 and report.cases == 1 and visited == ["native"],
           f"native controls must exclude ordinary and recursive host cases: {visited}, {report.out}")
    report = runner._run_cases("ordinary", cases[:4], True, frozenset({"any", "host", "toolchain"}),
                               native_controls=True)
    ensure(report.cases == 0 and not report.out and visited == ["native"],
           "modules without native controls must not execute or clutter the native report")


def _native_controls_fail_closed() -> None:
    with (patch.object(runner, "_module_names", return_value=["fixture"]),
          patch.object(runner, "_lanes", return_value=frozenset({"any", "guest"}))):
        report = runner.run(native_controls=True)
    ensure(report.findings == 1 and "requires the provisioned Sail toolchain" in "\n".join(report.out),
           "a missing native toolchain cannot turn every native case into a passing skip")

    def empty_module(*_args: object, **_kwargs: object) -> runner.ModuleReport:
        return runner.ModuleReport()

    def threads(**_kwargs: object) -> ThreadPoolExecutor:
        return ThreadPoolExecutor(max_workers=1)

    with (patch.object(runner, "_module_names", return_value=["fixture"]),
          patch.object(runner, "_lanes", return_value=frozenset({"toolchain"})),
          patch.object(runner, "_run_module", side_effect=empty_module),
          patch.object(runner, "ProcessPoolExecutor", side_effect=threads)):
        report = runner.run(native_controls=True)
    ensure(report.findings == 1 and "empty native-control suite" in "\n".join(report.out),
           f"an empty native selection cannot pass: {report.out}")
    for invoke in (lambda: runner.run(native_controls=True, only="runner"),
                   lambda: runner.run(native_controls=True, shard=Shard(1, 2))):
        try:
            invoke()
        except ValueError as error:
            ensure("--native-controls" in str(error), "conflicting selections need a named refusal")
        else:
            raise AssertionError("native controls must not silently narrow another selection")


def _refused_selection_clears_stale_progress() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-runner-refusal-progress-") as temporary:
        record = Path(temporary) / "units.json"
        for native in (False, True):
            timings.write(record, [{"kind": "module", "name": "previous-run", "cases": 1}])
            with (patch.object(runner, "_module_names", return_value=["fixture"]),
                  patch.object(runner, "_lanes", return_value=frozenset({"any", "guest"}))):
                report = runner.run(record=record, native_controls=native,
                                    shard=None if native else Shard(1, 2))
            ensure(report.findings == 1 and timings.read(record) == [],
                   f"a refused selection must not retain another run's timing snapshot: {report.out}")


def cases() -> list[Case]:
    return [
        Case("selection-and-failures", _selection_and_failures),
        Case("load-errors", _load_errors),
        Case("failure-tracebacks", _failure_tracebacks),
        Case("module-load-tracebacks", _module_load_tracebacks),
        Case("skipped-cases-are-visible", _skipped_cases_are_visible),
        Case("empty-modules-fail-before-selection", _empty_modules_fail_before_selection),
        Case("captured-output", _captured_output),
        Case("spawn-isolation", _spawn_isolation),
        Case("empty-and-invalid", _empty_and_invalid),
        Case("blank-filter-is-refused", _blank_filter_is_refused),
        Case("shards-execute-the-selected-modules", _shards_execute_the_selected_modules),
        Case("declared-modules-share-their-cases", _declared_modules_share_their_cases),
        Case("declarations-are-read-from-the-line", _declarations_are_read_from_the_line),
        Case("shards-split-declared-modules-by-case", _shards_split_declared_modules_by_case),
        Case("module-timings-stay-out-of-the-report", _module_timings_stay_out_of_the_report),
        Case("progress-survives-an-earlier-stall", _progress_survives_an_earlier_stall),
        Case("progress-write-failure-keeps-verdict", _progress_write_failure_keeps_verdict),
        Case("native-controls-select-only-slow-toolchain-cases",
             _native_controls_select_only_slow_toolchain_cases),
        Case("native-controls-fail-closed", _native_controls_fail_closed),
        Case("refused-selection-clears-stale-progress", _refused_selection_clears_stale_progress),
    ]
