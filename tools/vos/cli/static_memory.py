# SPDX-License-Identifier: Apache-2.0
"""Replay static-memory placement, service, structure and reclamation experiments.

Service equivalence concerns a bounded research interpreter, without target admission.
Receipts bind the input bytes and working-tree implementation, including local edits.
"""

import argparse
import hashlib
import json
import subprocess
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from time import perf_counter
from typing import Any

from vos import static_memory as oracle
from vos import static_memory_corpus as witnesses
from vos import static_memory_envelope as envelope
from vos import static_memory_lending as lending
from vos import static_memory_manifest as manifest
from vos import static_memory_modes as mode_family
from vos import static_memory_mutants as mutants
from vos import static_memory_phases as phases
from vos import static_memory_reclaim as reclaim
from vos import static_memory_repr as representability
from vos import static_memory_scale as scale
from vos import static_memory_structure as structure
from vos import static_memory_transform as transform
from vos.receipts import file_digests as digests

SOURCES = (
    "tools/vos/static_memory.py", "tools/vos/static_memory_corpus.py",
    "tools/vos/cli/static_memory.py", "proofs/MemoryPlan.v", "tools/vos/memplan.py",
    "docs/implementation/static-memory/baseline.md",
    "docs/implementation/static-memory/corpus.md",
    "docs/implementation/static-memory/experiments.md",
)

EXPERIMENT_SOURCES: dict[str, tuple[str, ...]] = {
    "manifest": ("tools/vos/static_memory_manifest.py",
                 "tools/vos/corpus.py", "tools/vos/proofenv.py",
                 "docs/implementation/static-memory/artifact.md", manifest.PLAN),
    "structure": ("tools/vos/static_memory_structure.py",
                  "proofs/StaticMemoryLaminar.v",
                  "docs/implementation/static-memory/structure.md"),
    "transform": ("tools/vos/static_memory_transform.py",
                  "proofs/StaticMemoryService.v",
                  "docs/implementation/static-memory/transformations.md"),
    "reclaim": ("tools/vos/static_memory_reclaim.py",
                "docs/implementation/static-memory/reclamation.md",
                "tools/vos/revocation.py"),
    "lending": ("tools/vos/static_memory_lending.py",
                "docs/implementation/static-memory/lending.md"),
    "scale": ("tools/vos/static_memory_scale.py",
              "tools/vos/static_memory_bounds.py",
              "docs/implementation/static-memory/scaling.md",
              "tools/vos/cli/placement.py"),
    "modes": ("tools/vos/static_memory_modes.py",
              "docs/implementation/static-memory/modes.md"),
    "mutants": ("tools/vos/static_memory_mutants.py",
                "docs/implementation/static-memory/mutants.md",
                "tools/vos/static_memory_scale.py"),
    "repr": ("tools/vos/static_memory_repr.py",
             "docs/implementation/static-memory/representability.md"),
    "envelope": ("tools/vos/static_memory_envelope.py",
                 "docs/implementation/static-memory/envelope.md",
                 "tools/vos/static_memory_reclaim.py", "tools/vos/revocation.py"),
    "phases": ("tools/vos/static_memory_phases.py",
               "docs/implementation/static-memory/phases.md",
               "docs/assurance/revocation-qualification.md"),
}


def identity(root: Path, names: tuple[str, ...]) -> dict[str, Any]:
    """Bind the actual source bytes; a Git revision alone misses local changes."""
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True,
        text=True, check=True, timeout=30).stdout.strip()
    status = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=normal"],
        capture_output=True, text=True, check=True, timeout=30).stdout
    return {
        "revision": revision,
        "working_tree_dirty": bool(status),
        "sources_sha256": digests(root, names),
    }


def read_input(path: Path) -> tuple[object, str]:
    """Read once so parsing and receipt hashing refer to the same input bytes."""
    data = path.read_bytes()
    return json.loads(data), hashlib.sha256(data).hexdigest()


def parser() -> tuple[argparse.ArgumentParser, manifest.Registration]:
    """Capture the command inventory from the same action used to parse the request."""
    result = argparse.ArgumentParser(suggest_on_error=True, prog="run.py static-memory", description=__doc__.splitlines()[0])
    action = result.add_argument("action", choices=("corpus", "compare", "check",
                                                   *EXPERIMENT_SOURCES))
    result.add_argument("--json", action="store_true", help="emit the replayable receipt")
    result.add_argument("--case", help="select one named synthetic witness")
    result.add_argument("--contract", type=Path, help="read one explicit research contract")
    result.add_argument("--candidate", type=Path, help="check a candidate against --contract")
    result.add_argument("--max-nodes", type=int,
                        help="bounded exact-search budget; exhaustion is incomplete")
    result.add_argument("--sizes", type=int, nargs="+",
                        help="scale only: positive synthetic family object counts")
    result.add_argument("--q5-max-leaves", type=int,
                        help="scale only: bounded existing Q5 enumeration leaves")
    result.add_argument("--replay", action="store_true",
                        help="manifest only: replay every other action at its smallest budget")
    return result, manifest.registration(action, SOURCES, EXPERIMENT_SOURCES)


def replay(argv: list[str]) -> tuple[int, Any]:
    """Execute one command action and decode its exact printed receipt."""
    stream = StringIO()
    with redirect_stdout(stream):
        code = main(argv)
    return code, json.loads(stream.getvalue())


def experiment(args: argparse.Namespace, root: Path, registration: manifest.Registration) -> int:
    """Keep new research receipts separate from ordinary supplied-plan checking."""
    receipt = identity(root, (*SOURCES, *EXPERIMENT_SOURCES[args.action]))
    if args.action == "manifest":
        result = manifest.report(root, registration, digest_sources=digests,
                                 run=replay, replay=args.replay)
    elif args.action == "structure":
        result = structure.report(receipt["revision"])
    elif args.action == "transform":
        result = transform.transformation_report(receipt["revision"])
    elif args.action == "reclaim":
        result = reclaim.report(root)
    elif args.action == "lending":
        result = lending.report(root)
    elif args.action == "modes":
        result = mode_family.report(receipt["revision"])
    elif args.action == "mutants":
        result = mutants.report(receipt["revision"])
    elif args.action == "repr":
        result = representability.report(root, receipt["revision"])
    elif args.action == "envelope":
        result = envelope.report(root)
    elif args.action == "phases":
        result = phases.report(receipt["revision"])
    else:
        result = scale.report(root, receipt["revision"],
                              sizes=tuple(args.sizes or (8, 32, 128)),
                              work_budget=args.max_nodes or 100000,
                              q5_max_leaves=args.q5_max_leaves or 256)
    receipt.update({"schema": "static-memory-experiment-v1", "action": args.action,
                    "experiment": result})
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(result.get("scope", "finite host research; no target admission"))
        print(f"{args.action}: {'refused' if result.get('errors') else 'replayed'}")
        print("Use --json for contracts, source identities, measurements and open obligations.")
    return 1 if result.get("errors") else 0


def timeline(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Observe all state changes, with end events preceding new starts."""
    return [witnesses.ledger(raw, time) for time in witnesses.event_times(raw)]


def requests(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Optional diagnostics have their own schema, outside placement constraints."""
    queries = raw.get("requests", [])
    if not isinstance(queries, list):
        raise TypeError("requests must be a list")
    result: list[dict[str, Any]] = []
    required = {"time", "owner", "arena", "size"}
    for request in queries:
        if not isinstance(request, dict) or not required <= request.keys():
            raise ValueError("request requires time, owner, arena and size")
        if request.keys() - (required | {"alignment"}):
            raise ValueError("unknown request fields")
        if any(not isinstance(request[key], str) or not request[key].strip()
               for key in ("owner", "arena")):
            raise ValueError("request owner and arena must be nonempty strings")
        result.append(witnesses.diagnose_request(
            raw, request["time"], request["owner"], request["arena"],
            request["size"], request.get("alignment", 1)))
    return result


def selected(args: argparse.Namespace,
             revision: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Choose the declared contracts without silently falling back after bad input."""
    if args.contract is not None:
        raw, digest = read_input(args.contract)
        oracle.parse_case(raw)
        if not isinstance(raw, dict):
            raise ValueError("contract must be an object")
        return [raw], {"contract_sha256": digest}
    cases = witnesses.corpus(revision)
    if args.case is not None:
        cases = [case for case in cases if case["name"] == args.case]
        if not cases:
            raise ValueError(f"unknown case: {args.case}")
    return cases, {}


def main(argv: list[str] | None = None) -> int:
    command, registration = parser()
    args = command.parse_args(argv)
    if args.max_nodes is not None and args.max_nodes < 1:
        command.error("--max-nodes must be positive")
    if args.max_nodes is not None and args.action not in ("compare", "scale"):
        command.error("--max-nodes is supported by compare and scale")
    if args.sizes is not None and (args.action != "scale" or any(n < 1 for n in args.sizes)):
        command.error("--sizes requires scale and positive object counts")
    if args.q5_max_leaves is not None and (args.action != "scale" or args.q5_max_leaves < 1):
        command.error("--q5-max-leaves requires scale and a positive budget")
    if args.replay and args.action != "manifest":
        command.error("--replay requires manifest")
    if args.case and args.contract:
        command.error("--case and --contract are mutually exclusive")
    if args.candidate and (args.action != "check" or not args.contract):
        command.error("--candidate requires check --contract")
    if args.action in EXPERIMENT_SOURCES and (args.case or args.contract or args.candidate):
        command.error("this experiment uses declared fixtures; case/contract/candidate are unsupported")
    root = Path(__file__).resolve().parents[3]
    try:
        if args.action in EXPERIMENT_SOURCES:
            return experiment(args, root, registration)
        args.max_nodes = args.max_nodes or 100000
        report = identity(root, SOURCES)
        cases, bindings = selected(args, report["revision"])
        report.update(bindings)
        report.update({
            "schema": "static-memory-research-v1",
            "scope": "finite host research; no target admission or service-equivalence claim",
            "action": args.action,
            "settings": {"max_nodes": args.max_nodes},
            "cases": [],
        })
        failed = False
        for raw in cases:
            case = oracle.parse_case(raw)
            item: dict[str, Any] = {"contract": raw}
            if args.action == "corpus":
                errors = oracle.check_placement(case, oracle.standing_placement(case))
                item["standing_errors"] = errors
                if errors:
                    failed = True
                else:
                    item["timeline"] = timeline(raw)
                    item["requests"] = requests(raw)
            elif args.action == "compare":
                started = perf_counter()
                item["heuristics"] = oracle.compare_heuristics(case, work_budget=args.max_nodes)
                item["exact"] = oracle.solve_exact(case, work_budget=args.max_nodes)
                item["search_elapsed_seconds"] = perf_counter() - started
                item["elapsed_is_reproducible"] = False
                if item["exact"]["status"] == "optimal":
                    item["optimality_replay"] = oracle.verify_optimality(
                        case, item["exact"], work_budget=args.max_nodes)
                    failed = failed or item["optimality_replay"]["status"] == "rejected"
                failed = failed or item["exact"]["status"] == "infeasible"
            else:
                candidate: object = oracle.standing_placement(case)
                if args.candidate is not None:
                    candidate, digest = read_input(args.candidate)
                    report["candidate_sha256"] = digest
                item["errors"] = oracle.check_placement(case, candidate)
                item["accepted"] = not item["errors"]
                failed = failed or not item["accepted"]
            report["cases"].append(item)
        if args.action == "corpus" and args.contract is None:
            report["q5_bridge"] = witnesses.q5_bridge(root, report["revision"])
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        print(json.dumps({"error": str(error), "status": "malformed-or-unreadable"})
              if args.json else f"FAIL static-memory: {error}")
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(report["scope"])
        for item in report["cases"]:
            name = item["contract"]["name"]
            if args.action == "compare":
                exact = item["exact"]
                replay = item.get("optimality_replay", {}).get("status", "n/a")
                print(f"{name}: {exact['status']}; nodes={exact['nodes']}; replay={replay}")
                for arena in exact["arenas"]:
                    print(f"  {arena['arena']}: load={arena['charged_load_lower_bound']} "
                          f"proved={arena['proven_lower_bound']} span={arena['best_span']} "
                          f"optimality_gap={arena['optimality_gap']} "
                          f"span_over_load={arena['best_span_over_load']}")
            elif args.action == "check":
                print(f"{name}: {'accepted' if item['accepted'] else 'refused'} "
                      f"{item['errors']}")
            else:
                print(f"{name}: {len(item.get('timeline', []))} event snapshots; "
                      f"standing errors={item['standing_errors']}")
        print("Use --json for contracts, cost assumptions, source hashes and full evidence.")
    return 1 if failed else 0
