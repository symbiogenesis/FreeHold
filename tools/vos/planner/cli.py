# SPDX-License-Identifier: Apache-2.0
# Adapted for FreeHold from ArenaPlan. See [provenance](../../../THIRD-PARTY.md#optional-static-memory-research-tools).
"""Validate per-action inputs and run checked FreeHold placement operations."""

import argparse
import json
from functools import partial
from pathlib import Path
from typing import Any

from vos.jsonutil import unique_object
from vos.planner import contracts, resources, structure
from vos.planner import core as planner
from vos.planner._corpus import service_demo
from vos.receipts import digest_bytes


def read_json(path: Path, inputs: dict[str, str]) -> object:
    data = path.read_bytes()
    inputs[str(path)] = digest_bytes(data)
    hook = partial(unique_object, duplicate_error=lambda key: ValueError(f"duplicate JSON field: {key}"))
    return json.loads(data, object_pairs_hook=hook)


def load_candidate(path: Path, inputs: dict[str, str], _: planner.Instance) -> planner.Placement:
    """Optional input is read only after the baseline has been checked and retained."""
    raw = read_json(path, inputs)
    if not isinstance(raw, list):
        raise TypeError("candidate placement must be an array")
    return raw


def run(args: argparse.Namespace, inputs: dict[str, str]) -> dict[str, Any]:
    actions = {
        "instance": {"plan", "check", "solve", "verify"},
        "baseline": {"plan"},
        "candidate": {"plan", "check"},
        "contract": {"contracts"},
        "resource_budget": {"resources", "resource-proof"},
        "evidence": {"verify"},
        "work_budget": {"plan", "solve", "demo"},
        "replay_budget": {"plan", "solve", "demo", "verify", "resources", "resource-proof"},
        "certify": {"plan", "solve", "demo"},
        "two_stack": {"plan", "demo"},
        "two_stack_max_objects": {"plan", "demo", "structure-corpus"},
    }
    for option, supported in actions.items():
        if hasattr(args, option) and args.action not in supported:
            flag = "--" + option.replace("_", "-")
            raise ValueError(f"{flag} is only supported by {', '.join(sorted(supported))}")
    work_budget = getattr(args, "work_budget", 0)
    replay_budget = getattr(args, "replay_budget", 100000)
    certify = getattr(args, "certify", False)
    two_stack_enabled = getattr(args, "two_stack", False)
    limit = getattr(args, "two_stack_max_objects", None)
    if work_budget < 0 or replay_budget < 1:
        raise ValueError("work budget must be nonnegative and replay budget positive")
    two_stack = None
    if two_stack_enabled or args.action == "structure-corpus":
        if limit is None:
            raise ValueError("--two-stack-max-objects is required for the two-stack candidate")
        if args.action == "structure-corpus":
            return structure.corpus_report(max_objects=limit)
        two_stack = structure.TwoStackCandidate(max_objects=limit)
    elif limit is not None:
        raise ValueError("--two-stack-max-objects requires --two-stack or structure-corpus")
    if args.action in {"resources", "resource-proof"}:
        budget = getattr(args, "resource_budget", None)
        raw = read_json(budget, inputs) if budget else resources.demo_resources()
        report = resources.analyze_resources(raw, max_work=replay_budget)
        result = {"resource_contract": report, "status": report["status"], "errors": report["errors"]}
        if args.action == "resource-proof" and not report["errors"]:
            result["holdfast_source"] = resources._render_certificate(report)
        return result
    if args.action == "contracts":
        contract = getattr(args, "contract", None)
        raw = read_json(contract, inputs) if contract else contracts.demo_contract()
        result = contracts.extract_contract(raw)
        planner.parse_instance(result["instance"])
        return result
    candidates: list[planner.Candidate] = []
    demo = None
    if args.action == "demo":
        demo, baseline, candidate = service_demo()
        instance = planner.parse_instance(demo)
        candidates.append(candidate)
    else:
        if not hasattr(args, "instance"):
            raise ValueError("--instance is required for this action")
        instance = planner.parse_instance(read_json(args.instance, inputs))
        if args.action == "solve":
            return planner.solve(instance, work_budget=work_budget, certify=certify, replay_budget=replay_budget)
        if args.action == "verify":
            if not hasattr(args, "evidence"):
                raise ValueError("verify requires --evidence")
            saved = read_json(args.evidence, inputs)
            return {"evidence": planner.verify_evidence(instance, saved, work_budget=replay_budget)}
        paths = getattr(args, "candidate", [])
        if args.action == "check":
            if len(paths) != 1:
                raise ValueError("check requires exactly one --candidate")
            return planner.plan(instance, read_json(paths[0], inputs), work_budget=0)
        if args.action != "plan" or not hasattr(args, "baseline"):
            raise ValueError("plan requires --baseline")
        baseline = read_json(args.baseline, inputs)
        candidates.extend(partial(load_candidate, path, inputs) for path in paths)
    if two_stack is not None:
        candidates.append(two_stack)
    result = planner.plan(instance, baseline, candidates=candidates, work_budget=work_budget,
                          certify=certify, replay_budget=replay_budget)
    if two_stack is not None:
        result["two_stack_candidate"] = two_stack.last_evidence
    if demo is not None:
        result.update(instance=demo, baseline=baseline,
                      measurement_scope="constructed non-ML scratch example, not a target benchmark")
    return result
