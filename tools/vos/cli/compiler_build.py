# SPDX-License-Identifier: Apache-2.0
"""Build with validated default reuse, prime compilation hints, or inspect read-only."""

import argparse
import hashlib
import json
import sys
from dataclasses import asdict
from pathlib import Path

from vos import compiler_build
from vos.cli import positive_int
from vos.corpus import find_root
from vos.q39_parser_capture import observe
from vos.q39_parser_inputs import InputSources, PreparedObservation, prepare
from vos.q39_parser_static import FileBinding, derive_argument_sites
from vos.receipts import digest

_TIMING_BASIS = FileBinding(Path("/root/build/lane-plan-q39-matched-20261129/parser-observation/continuation.json"),
                            "8f2ac8b3f021c8f628f2bbe5b8b028d312c0849bc2710ed18ed3bb64dcd5b75b")
_TIMING_CHECKER = "512386977ad72517d53ba0338139e111b1cb594b46bc3549bdb388242b8316bb"


def _verify_timing_basis(prepared: PreparedObservation) -> None:
    _TIMING_BASIS.verify()
    if (prepared.checker.sha256 != _TIMING_CHECKER or prepared.basis is None
            or prepared.basis.candidate != "vm-clean-rebuild-1"):
        raise ValueError("timed observation requires the sealed matched-stop checker")


def _observe_parser(source: Path, revision: str, owner: str, lane_root: Path,
                    capture: bool, timed_preflight: bool = False) -> int:
    root = find_root()
    evidence = root / "docs/implementation/retained-evidence/q39"
    historical = evidence / "bounded-parser-profile-20261013"

    def tool(name: str) -> FileBinding:
        path = (Path("/usr/bin") / name).resolve(strict=True)
        return FileBinding(path, digest(path))

    try:
        driver_paths = [root / "tools/vos/cli/compiler_build.py"]
        driver_paths.extend(root / f"tools/vos/q39_parser_{name}.py"
                            for name in ("capture", "inputs", "observation", "static", "timed_capture", "timing"))
        driver = tuple(FileBinding(path, digest(path)) for path in driver_paths)
        sources = InputSources(
            FileBinding(historical / "operation.json",
                        "6fd43884e92d8d651840b820dcdb41a4c0434076ab0d9aa5b4ca78fecb3c7815"),
            FileBinding(historical / "bindings.json.gz",
                        "cf2446db80e536efa857b392b8a2a4b9b700c3a57036f34e0040e58b13be46de"),
            FileBinding(evidence / "gdb-worker-controls-20261129/raw-controls.tar.gz",
                        "de44b9407ee1cfe375709f93a61bcbeb6e5a838f02fa6db2533aa7f703a78af9"),
            source, tool("git"), driver,
        )
        catalog = FileBinding(evidence / "compilation-candidates-20261012.json.archive.gz",
                              "ff32223d8175be3e5d9723f592b7d837aebd88a36ffdb3e7b9f2df0be7e72ea0")
        objdump, addr2line = tool("objdump"), tool("addr2line")
        prepared = prepare(sources, catalog=catalog, objdump=objdump, addr2line=addr2line)
        if timed_preflight:
            _verify_timing_basis(prepared)
            cwd = lane_root / "parser-timing"
            ledger = prepared.continuation(checkout=root, revision=revision, owner=owner,
                                           lane_root=lane_root, cwd=cwd, driver=driver)
            argument = derive_argument_sites(checker=prepared.checker, typeops=prepared.typeops,
                                             phase=prepared.static, objdump=objdump, addr2line=addr2line)
            prepared.recheck()
            _TIMING_BASIS.verify()
            print(json.dumps({"candidate": ledger.basis.candidate, "timed_sites": asdict(argument.sites),
                              "disassembly_sha256": hashlib.sha256(argument.disassembly).hexdigest(),
                              "source_lines_sha256": hashlib.sha256(argument.source_lines).hexdigest(),
                              "checked_inputs": len(ledger.expected), "capture": "not_run"}, sort_keys=True))
            return 0
        cwd = lane_root / "parser-observation"
        if capture:
            result = observe(prepared, checkout=root, revision=revision, owner=owner,
                             lane_root=lane_root, cwd=cwd, driver=driver)
            if result.observation is not None:
                print(f"compiler-build: observed {result.observation.phase}; evidence in {cwd}")
                return 0
            print(f"compiler-build: Parser observation unresolved: {result.failure}; evidence in {cwd}",
                  file=sys.stderr)
            return 1
        ledger = prepared.continuation(checkout=root, revision=revision, owner=owner,
                                       lane_root=lane_root, cwd=cwd, driver=driver)
        print(f"compiler-build: checked {len(ledger.expected)} Parser observation inputs; output {cwd}; "
              "capture not run")
    except (OSError, ValueError) as error:
        print(f"compiler-build: Parser observation refused: {error}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py compiler-build", description=__doc__)
    operations = parser.add_subparsers(dest="operation", required=True)
    observe_parser = operations.add_parser("observe-parser", suggest_on_error=True,
                                          help="verify or run the single stopped Q39 observation")
    observe_parser.add_argument("--source", metavar="DIR", type=Path, required=True,
                                help="private compiler source directory")
    observe_parser.add_argument("--revision", metavar="COMMIT", required=True,
                                help="exact committed public worktree revision")
    observe_parser.add_argument("--owner", metavar="NAME", required=True,
                                help="person or session responsible for this observation")
    observe_parser.add_argument("--lane-root", metavar="DIR", type=Path, required=True,
                                help="native directory for this observation")
    observer_mode = observe_parser.add_mutually_exclusive_group()
    observer_mode.add_argument("--capture", action="store_true", help="consume the one-shot launch allowance")
    observer_mode.add_argument("--timed-preflight", action="store_true",
                               help="verify timed argument sites without launching a checker")
    for operation in ("build", "status", "prime"):
        command = operations.add_parser(operation, suggest_on_error=True)
        for option, metavar, description in (
                ("--source", "DIR", "compiler source checkout"),
                ("--lane-root", "DIR", "native root for the output and cache directories"),
                ("--out", "DIR", "compiler output directory in this lane"),
                ("--cache", "DIR", "reuse index directory separate from the compiler output"),
                ("--driver-root", "DIR", "private compiler driver directory"),
                ("--driver-manifest", "FILE", "manifest of the private driver inputs"),
                ("--opam-root", "DIR", "opam root containing the selected switch"),
                ("--lock", "FILE", "compiler toolchain lock file"),
                ("--configuration", "FILE", "compiler build configuration JSON")):
            command.add_argument(option, type=Path, required=True, metavar=metavar, help=description)
        command.add_argument("--source-revision", metavar="COMMIT", required=True,
                             help="exact compiler source commit")
        command.add_argument("--switch", metavar="NAME", required=True, help="opam switch name")
        command.add_argument("--kernel-profile", choices=("standard", "vm"), required=True,
                             help="checker kernel profile")
        command.add_argument("--jobs", metavar="N", type=positive_int, default=1,
                             help="maximum parallel build jobs (default %(default)s)")
        command.add_argument("--reuse-from", metavar="FILE", type=Path, required=operation == "prime",
                             help="explicit candidate; prime authenticates compilation without an audit")
        command.add_argument("--relocation", metavar="FILE", type=Path,
                             help="explicit catalog/seal/mapping connection; read-only status only")
        command.add_argument("--json", action="store_true")
        if operation == "build":
            command.add_argument("--fresh", action="store_true", help="bypass both reuse tiers and the index")
            command.add_argument("--profile", action="store_true", help="request new kernel profile output")
    args = vars(parser.parse_args(argv))
    operation = args.pop("operation")
    if operation == "observe-parser":
        return _observe_parser(**args)
    as_json = args.pop("json")
    try:
        report = compiler_build.run(compiler_build.Settings(**args), find_root(),
                                    status=operation == "status", prime=operation == "prime")
    except OSError, ValueError, TypeError, SystemExit:
        print("compiler-build: refused invalid, changed or unavailable operation inputs", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2))
    else:
        print(f"compiler-build: {report['status']}; {report['candidate_reason']}")
        for name, phase in report["phases"].items():
            print(f"  {name}: {phase['action']} ({phase['status']})")
        validation = report["validation_seconds"]
        timing = "n/a" if validation is None else f"{validation:.2f}s"
        print(f"  validation: {timing}; operation: {report['controller_operation_seconds']:.2f}s; reused timings are historical")
    return 0 if report["outcome"] in {"complete", "status"} else 1
