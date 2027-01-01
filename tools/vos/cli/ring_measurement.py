# SPDX-License-Identifier: Apache-2.0
"""Compare supplied ring observations with their bound identities and declaration."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from vos import corpus
from vos import ring as ring_owner
from vos.receipts import file_digests
from vos.ring_measurement import SCOPE, analyze, project_scalar
from vos.roster_measurement import join_allocation, read_inputs


def _display(value: str) -> str:
    """Escape capture text for terminals without changing structured identifiers."""
    return json.dumps(value, ensure_ascii=True)[1:-1]


def _evidence(report: dict[str, object]) -> None:
    for field in ("identity", "capture_sha256", "expected_identity_sha256",
                  "declaration_sha256", "sources_sha256", "policy_sha256", "bursts_sha256",
                  "allocation_capture_sha256", "allocation_expected_identity_sha256"):
        if field in report:
            print(f"  {field}: {json.dumps(report[field], sort_keys=True)}")


def _project_scalar(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py ring-measurement --project-scalar",
        description="Project one bounded copy-ring replay and its independently supplied charges.",
    )
    parser.add_argument("evidence", type=Path, help="scalar ring layout and expected identities")
    parser.add_argument("--charges", type=Path, required=True, help="independent scalar charge evidence")
    parser.add_argument("--elf", type=Path, required=True, help="exact scalar ELF")
    parser.add_argument("--trace", type=Path, required=True, help="exact scalar commit trace")
    args = parser.parse_args(argv)
    try:
        report = project_scalar(args.evidence.read_bytes(), args.charges.read_bytes(),
                                args.elf.read_bytes(), args.trace, corpus.find_root())
        rendered = json.dumps(report, indent=2)
    except (OSError, ValueError, RecursionError) as error:
        print(f"FAIL ring-measurement scalar projection: {_display(str(error))}", file=sys.stderr)
        return 2
    print(rendered)
    return 0


def _show_timeline(view: dict[str, Any], args: argparse.Namespace) -> int:
    from vos import ipc_timeline

    if args.compare is not None:
        view["comparison"] = ipc_timeline.compare(view, args.compare.read_bytes())
    print(json.dumps(view, indent=2) if args.json else ipc_timeline.render(view))
    return int(args.compare is not None and view["comparison"]["first_difference"] is not None)


def _lifecycle(argv: list[str]) -> int:
    from vos import lifecycle_timeline

    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py ring-measurement --replay-lifecycle",
        description="Compare scheduled recovery with the installed supervisor and show both request timelines.",
    )
    parser.add_argument("--json", action="store_true", help="include source identities, timing and publication positions")
    args = parser.parse_args(argv)
    try:
        report = lifecycle_timeline.analyze(corpus.find_root())
        print(json.dumps(report, indent=2) if args.json else lifecycle_timeline.render(report))
    except (OSError, TypeError, ValueError, RecursionError, KeyError, IndexError) as error:
        if args.json:
            print(json.dumps({"verdict": "malformed", "reason": str(error), "milestone_acceptance": "open"}))
        else:
            print(f"FAIL lifecycle measurement: {_display(str(error))}", file=sys.stderr)
        return 2
    return 0


def _replay_activity(argv: list[str], *, installed: bool) -> int:
    from vos import copy_installed_measurement, copy_recovery_measurement, ipc_timeline

    mode = "installed" if installed else "recovery"
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog=f"run.py ring-measurement --replay-{mode}",
        description=("Measure the protected copy calls and lifecycle in the six-member development image."
                     if installed else "Measure the retained interrupted and delivered scheduled copy requests."),
    )
    parser.add_argument("--json", action="store_true", help="include identities and instruction endpoints")
    parser.add_argument("--timeline", action="store_true", help="show ordered request events without payloads")
    parser.add_argument("--compare", type=Path, metavar="BASELINE", help="compare against saved --timeline --json output")
    args = parser.parse_args(argv)
    if args.compare is not None and not args.timeline:
        parser.error("--compare requires --timeline")
    try:
        reader = copy_installed_measurement if installed else copy_recovery_measurement
        root = corpus.find_root()
        report = reader.analyze(root)
        if args.timeline:
            return _show_timeline(ipc_timeline.project(root, report, installed=installed), args)
        rendered = json.dumps(report, indent=2)
    except (OSError, TypeError, ValueError, RecursionError, KeyError, IndexError) as error:
        if args.json:
            print(json.dumps({"verdict": "malformed", "reason": str(error), "milestone_acceptance": "open"}))
        else:
            print(f"FAIL {mode} measurement: {_display(str(error))}", file=sys.stderr)
        return 2
    if args.json:
        print(rendered)
    elif installed:
        print("ok installed development activity, roster acceptance open")
        print(f"  lifecycle retirements: {report['allocation']['teardown_count']}, reservations unmeasured")
        print(f"  queue after each call: {report['ring']['queue_after_call']}, charges unmeasured")
    else:
        print("ok retained scheduled recovery, roster acceptance open")
        print(f"  publication to client retirement result: {report['interrupted']['instructions']} instructions")
        print(f"  publication to client delivery result: {report['fresh']['instructions']} instructions")
        clocks = report["logical_ticks"]
        print(f"  queue samples {report['sampled_occupancy']} separated by {clocks['sample_interval']} logical ticks")
    return 0


def _replay_copy(argv: list[str]) -> int:
    from vos import ipc_monitor, ipc_timeline
    from vos import roster_measurements_runner as runner

    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py ring-measurement --replay-copy",
        description="Replay the standalone copy traces against trial bounds over one workload period.",
    )
    parser.add_argument("--sweep-budget-ticks", required=True, type=int, help="trial scan allowance in CLINT ticks")
    parser.add_argument("--quarantine-bytes", required=True, type=int, help="trial quarantine capacity in bytes")
    parser.add_argument("--response-budget-ticks", type=int,
                        help="optional trial limit from head publication through the client's last output read")
    parser.add_argument("--json", action="store_true", help="include identities and complete analyzer reports")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--timeline", choices=("lower", "upper"), help="show requests for one passing placement")
    output.add_argument("--monitor", action="store_true", help="check both placements against --response-budget-ticks")
    parser.add_argument("--compare", type=Path, metavar="BASELINE", help="compare against saved --timeline JSON")
    args = parser.parse_args(argv)
    if args.compare is not None and not args.timeline:
        parser.error("--compare requires --timeline")
    if args.monitor and args.response_budget_ticks is None:
        parser.error("--monitor requires --response-budget-ticks")
    try:
        trial = runner.Trial(args.sweep_budget_ticks, args.quarantine_bytes, args.response_budget_ticks)
        root = corpus.find_root()
        report = runner.analyze_retained_captures(root, trial)
        if args.monitor:
            result = ipc_monitor.analyze(root, report)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"{'ok' if result['passed'] else 'FAIL'} standalone copy monitor, roster acceptance open")
                for name, placement in result["placements"].items():
                    print(f"  {name}: {placement['visits']} visits, {placement['idle_visits']} idle, "
                          f"trial limits met: {placement['within_trial_limits']}")
                    for row in placement["requests"]:
                        print(f"    publication {row['publication']} visit {row['assigned_visit']} {row['visit']}, "
                              f"{row['client_ticks']} ticks, {row['illegal_edge'] or row['response']}")
            return int(not result["passed"])
        if args.timeline and report["within_trial_limits"]:
            return _show_timeline(ipc_timeline.timed(report, args.timeline), args)
        rendered = json.dumps(report, indent=2)
    except (OSError, TypeError, ValueError, RecursionError, KeyError, IndexError) as error:
        if args.json:
            print(json.dumps({"verdict": "malformed", "reason": str(error), "milestone_acceptance": "open"}))
        else:
            print(f"FAIL copy replay: {_display(str(error))}", file=sys.stderr)
        return 2
    if args.json:
        print(rendered)
    else:
        print(f"{'ok' if report['within_trial_limits'] else 'FAIL'} standalone copy trial, roster acceptance open")
        for name, item in report["placements"].items():
            domain = item["allocation"]["domains"][0]
            queue = item["ring"]["rings"][0]
            print(f"  {name}: swept {domain['swept_capability_bytes_total']} bytes in "
                  f"{domain['sweep_ticks_total']}/{trial.sweep_budget_ticks} ticks, quarantine "
                  f"{domain['quarantine_peak_bytes']}/{trial.quarantine_capacity_bytes} bytes, queue "
                  f"{queue['queue_high_water']}/{queue['capacity']}, peak charge "
                  f"{queue['max_activation_cost']}/{queue['slot_budget']} declaration units")
            for size, policy in item["matched_policies"].items():
                print(f"    batch {size}: {policy['requests']} matched requests, {policy['visits']} visits, "
                      f"{policy['visit_ticks']} visit ticks, {policy['notifications']} notifications")
            work = item["work"]
            print(f"    {work['service_instructions']} service instructions over {work['public_calls']} "
                  f"public calls including {work['nested_calls']} nested calls")
            ledger = work["accounting"]
            print(f"    {ledger['instructions']['caller']} caller instructions, "
                  f"{sum(ledger['ticks'].values())} total ticks through final visit return, "
                  f"{ledger['ticks'].get('refused_submit', 0)} ticks inside refused submissions")
            for group, counts in item["response"]["groups"].items():
                print(f"    {group}: publication through client read at most {counts['max_client_ticks']} "
                      f"ticks over {counts['requests']} observed requests")
            if item["response"]["late_publications"]:
                print(f"    {len(item['response']['late_publications'])} requests exceeded the "
                      f"{trial.response_budget_ticks}-tick trial response limit")
            for finding in (*item["allocation"]["findings"], *item["ring"]["findings"]):
                print(f"    {_display(finding)}")
    return 0 if report["within_trial_limits"] else 1


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    if args_list[:1] == ["--replay-lifecycle"]:
        return _lifecycle(args_list[1:])
    if args_list[:1] == ["--replay-copy"]:
        return _replay_copy(args_list[1:])
    if args_list and args_list[0] in ("--replay-recovery", "--replay-installed"):
        return _replay_activity(args_list[1:], installed=args_list[0] == "--replay-installed")
    if args_list[:1] == ["--project-scalar"]:
        return _project_scalar(args_list[1:])
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py ring-measurement", description=__doc__,
        epilog="See --project-scalar, --replay-copy, --replay-recovery or --replay-installed with --help. "
               "All three replays support --timeline and --compare. Use --replay-lifecycle to compare supervisors.",
    )
    parser.add_argument("capture", type=Path, help="ring capture JSON under roster-measurement")
    parser.add_argument("--expected-identity", type=Path, required=True,
                        help="independent roster, image, composition and capture identities")
    parser.add_argument("--json", action="store_true", help="emit identities, accounting and exact rates")
    parser.add_argument("--bursts", type=Path, help="isolated partial-batch observations")
    parser.add_argument("--policy", type=Path, help="independently bound burst profiles and tick limits")
    parser.add_argument("--allocation-capture", type=Path,
                        help="also check a teardown capture from the same roster and observation window")
    parser.add_argument("--allocation-expected-identity", type=Path,
                        help="independent expected identity of the allocation capture")
    args = parser.parse_args(args_list)
    if (args.bursts is None) != (args.policy is None):
        parser.error("--bursts and --policy must be supplied together")
    if (args.allocation_capture is None) != (args.allocation_expected_identity is None):
        parser.error("--allocation-capture and --allocation-expected-identity must be supplied together")
    root = corpus.find_root()
    report: dict[str, object] = {"scope": SCOPE, "milestone_acceptance": "open"}
    try:
        sources = file_digests(root, (
            "tools/vos/ring_measurement.py", "tools/vos/jsonutil.py",
            *(("tools/vos/ring_bursts.py",) if args.bursts is not None else ()),
            *(("tools/vos/allocation_churn.py",) if args.allocation_capture is not None else ()),
            "tools/vos/cli/ring_measurement.py", "tools/vos/roster_measurement.py",
            "tools/vos/ring.py", "tools/vos/schema.py", "tools/vos/schema_diagnostics.py",
            "docs/implementation/contracts/roster-measurement.md",
        ))
        report["sources_sha256"] = sources
        paths = [("capture", args.capture), ("expected_identity", args.expected_identity),
                 ("declaration", root / ring_owner.DECLARATION)]
        if args.bursts is not None:
            paths.extend([("bursts", args.bursts), ("policy", args.policy)])
        if args.allocation_capture is not None:
            paths.extend([("allocation_capture", args.allocation_capture),
                          ("allocation_expected_identity", args.allocation_expected_identity)])
        inputs = read_inputs(paths, report.__setitem__)
        # Preserve available byte identities even when analysis refuses. Roster,
        # image and composition identities are published only after validation.
        result = analyze(inputs["capture"], inputs["expected_identity"], root,
                         declaration_blob=inputs["declaration"])
        allocation = None
        allocation_ok = True
        joined: dict[str, object] = {}
        if args.allocation_capture is not None:
            allocation = join_allocation(result, inputs["allocation_capture"], inputs["allocation_expected_identity"])
            allocation_ok = allocation["within_declared_limits"] is True
            joined = {"allocation": allocation, "ring_verdict": result.verdict,
                      "verdict": result.verdict if allocation_ok else "exceeds_limits",
                      "allocation_capture_sha256": report["allocation_capture_sha256"],
                      "allocation_expected_identity_sha256": report["allocation_expected_identity_sha256"]}
        progress: dict[str, object] = {}
        if args.bursts is not None and not result.findings:
            from vos import ring_bursts

            progress["progress"] = ring_bursts.analyze(result, inputs["policy"], inputs["bursts"])
        report.update({"identity": result.identity, "capture_sha256": result.capture_sha256,
                       "expected_identity_sha256": result.expected_identity_sha256,
                       "declaration_sha256": result.declaration_sha256, "sources_sha256": sources})
        # Decodable observations can sum or multiply into an exact value beyond
        # the interpreter's decimal conversion limit. Check the entire report
        # before publishing either a success line or partial measurements.
        try:
            rendered = json.dumps({**asdict(result), **joined, **progress, "sources_sha256": sources}, indent=2)
        except ValueError as error:
            raise ValueError(f"exact measurement report cannot be encoded as JSON: {error}") from error
    except (OSError, TypeError, ValueError, RecursionError) as error:
        report.update({"verdict": "malformed", "reason": str(error)})
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"FAIL ring-measurement: {_display(str(error))}; {SCOPE}; milestone acceptance open")
            _evidence(report)
        return 2
    if args.json:
        print(rendered)
    else:
        print(f"{'FAIL' if result.findings else 'ok'} ring-measurement: {result.verdict}; "
              f"{SCOPE}; milestone acceptance open")
        for ring in result.rings:
            print(f"  {_display(ring.ring_id)}: queue {ring.queue_high_water}/{ring.capacity}, "
                  f"batch {ring.batch_high_water}/{ring.max_batch_size}, "
                  f"cost {ring.max_activation_cost}/{ring.slot_budget} declaration_units; "
                  f"unmeasured tail {ring.unmeasured_tail_ticks} ticks")
        for finding in result.findings:
            print(f"  {_display(finding)}")
        if progress:
            print(f"  progress: {json.dumps(progress['progress'], sort_keys=True)}")
        if allocation is not None:
            print(f"{'ok' if allocation_ok else 'FAIL'} allocation-churn: "
                  f"{json.dumps(allocation['totals'], sort_keys=True)}")
            print(f"  domains: {json.dumps(allocation['domains'], sort_keys=True)}")
            if allocation["findings"] != []:
                print(f"  findings: {json.dumps(allocation['findings'])}")
        _evidence(report)
    return 1 if result.findings or not allocation_ok else 0
