# SPDX-License-Identifier: Apache-2.0
"""Inspect, check, sync, replay, and publish HoldFast pilot pin updates."""

import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path, PureWindowsPath

from vos import (
    composition_packet,
    holdfast_handoff_census,
    holdfast_packet_entry,
    holdfast_pin,
    holdfast_readiness,
)
from vos.corpus import find_root


def _resolve_holdfast_path(root: Path, raw: str | None) -> Path:
    if raw is None:
        return holdfast_pin.default_holdfast_repo(root)
    if sys.platform == "linux":
        win = PureWindowsPath(raw)
        if win.drive and len(win.drive) == 2 and win.drive[1] == ":":
            tail = "/".join(win.parts[1:])
            return Path(f"/mnt/{win.drive[0].lower()}/{tail}")
    return Path(raw)


def _cmd_status(root: Path, args: argparse.Namespace) -> int:
    pin_doc = holdfast_pin.load_pin(root)
    repo = _resolve_holdfast_path(root, args.holdfast)
    info = holdfast_pin.inspect_holdfast(repo, pin_doc, args.revision)
    if args.json:
        print(json.dumps(info, indent=2, sort_keys=True))
    else:
        print(f"current pin:  {info['current_revision']}")
        print(f"target head:  {info['target_revision']} ({info['commits_ahead']} commit(s) ahead)")
        print(f"changed files: {len(info['changed_files'])}")
        print(
            "licenses:     "
            f"REUSE.toml changed={info['reuse_toml_changed']}, "
            f"LICENSES changed={info['licenses_tree_changed']}, "
            f"Menhir changed={info['menhir_fork_changed']}"
        )
        impact = info["impact"]
        print(
            "impact:       "
            f"q35_producers={len(impact['q35_source_producers_changed'])}, "
            f"q25ba={len(impact['q25ba_inputs_changed'])}, "
            f"q25bb={len(impact['q25bb_inputs_changed'])}"
        )
    return 0


def _cmd_check(root: Path) -> int:
    findings = holdfast_pin.check_pin(root)
    if findings:
        for line in findings:
            print(f"FAIL {line}", file=sys.stderr)
        return 1
    pin_doc = holdfast_pin.load_pin(root)
    print(
        f"ok holdfast-pin: {pin_doc['revision'][:7]} across "
        f"{len(pin_doc['pinned_documents'])} document(s) and "
        f"{len(pin_doc['replays'])} active replay bundle(s)"
    )
    return 0


def _check_protected_code(history_rx: object, package_rx: object) -> None:
    """Bind the executable seen in every protected history to the selected fixed package."""
    if (not isinstance(history_rx, str) or not holdfast_pin._HEX64_RE.fullmatch(history_rx)
            or package_rx != history_rx):
        raise ValueError("protected packet history executable differs from the fixed package")


def _cmd_readiness(root: Path, args: argparse.Namespace) -> int:
    if args.switch_simulator and not args.switch_cuts:
        raise ValueError("--switch-simulator requires --switch-cuts")
    scorecard = holdfast_readiness.verify_active_pin(root, switch_cuts=args.switch_cuts)
    if args.switch_simulator:
        from vos import holdfast_switch_sail

        scorecard["switch_traces_sha256"] = holdfast_switch_sail.compare(root, args.switch_simulator)
        scorecard["ready_locally"].append("q25ba_sail_switch_blocks")
    pin = holdfast_pin.load_pin(root)
    # Early retained handoffs predate the native Q35 report schema.
    if scorecard["revision"] not in holdfast_readiness._PRE_LENGTH_REVISIONS:
        from vos import holdfast_q35

        scorecard["q35_machine_inputs"] = holdfast_q35.verify_active_q35(
            root, pin, profile_sha256=scorecard["toolchain"]["profile_sha256"],
        )
        scorecard["ready_locally"].append("q35_retained_machine_input_continuity")
    route = holdfast_pin.route_replays(root, pin)
    native_execution = None
    if route is None:
        scorecard["development_route"] = {"status": "receipts_not_selected"}
    elif route["revision"] != scorecard["revision"]:
        scorecard["development_route"] = {
            "status": "refresh_required", "previous_revision": route["revision"],
        }
    else:
        from vos import composition_packet_receipt, holdfast_native_ir

        evidence = root / holdfast_pin.EVIDENCE_REL
        packet, ir, execution = route["packet_package"], route["native_ir"], route["native_execution"]
        native = holdfast_native_ir.verify_active(root, evidence / ir["path"], ir["sha256"])
        native_execution = holdfast_native_ir.verify_retained_execution(
            root, evidence / execution["path"], execution["sha256"], verification=native,
        )
        scorecard["development_route"] = {
            "status": "matched",
            "packet_package": composition_packet_receipt.verify_retained(
                root, evidence / packet["path"], packet["sha256"],
            ),
            "native_ir": native,
            "native_execution": native_execution,
        }
        scorecard["ready_locally"].extend(
            ("q25ba_retained_fixed_package_metadata", "q25dd_native_ir_observations", "q25dd_retained_execution")
        )
        if "protected_history" in scorecard.get("readiness_audits", {}):
            _check_protected_code(
                scorecard["readiness_audits"]["protected_history"]["rx_sha256"],
                scorecard["development_route"]["packet_package"]["rx_sha256"],
            )
            scorecard["ready_locally"].append("q25ba_protected_histories_match_fixed_package")
        if "service_projection_sha256" in native:
            scorecard["ready_locally"].append("q25dd_service_control_flow_proof")
        if "packet_annotated_sha256" in native and "service_annotated_sha256" in native:
            scorecard["ready_locally"].append("q25dd_guarded_entry_and_erasure")
        if "optimizer" in native:
            scorecard["ready_locally"].append("q25dd_optimizer_translation")
        if "encoding_comparison" in scorecard["development_route"]["packet_package"]:
            scorecard["ready_locally"].append("q25ba_packet_encoding_comparison")
        if "translated_sail" in scorecard["development_route"]["packet_package"]:
            scorecard["ready_locally"].append("q25ba_translated_sail_trace_digests")
        optimizer = native.get("optimizer")
        if isinstance(optimizer, dict) and "resources" in optimizer:
            scorecard["ready_locally"].append("q25dd_native_placement_and_work_bounds")
            if "reuse_after_mask_change" in optimizer:
                scorecard["ready_locally"].append("q25dd_caller_saves_and_reuse")
        if "packet_stream" in native_execution:
            scorecard["ready_locally"].append("q25dd_successive_packets")
        if holdfast_handoff_census.requires_packet_verdict(route["revision"]):
            scorecard["ready_locally"].extend((
                "q25dd_native_call_routes", "q25dd_provider_reuse",
                "q25dd_interleaved_copy_requests", "q25dd_copy_span_authority",
            ))
        if "packet_projection_sha256" in native:
            scorecard["ready_locally"].extend(("q25dd_packet_execution_proof", "q25dd_payload_round_trip_proof"))
        if "client_histories" in native_execution:
            scorecard["ready_locally"].extend((
                "q25dd_client_frame_certificates", "q25dd_ordered_packet_and_service_accesses",
                "q25dd_helper_byte_histories",
            ))
    if args.portable_bundle:
        cfg_path = root / "model" / "config" / "verifiedos.json"
        scorecard["portable_bundle"] = holdfast_readiness.verify_portable_bundle(
            Path(args.portable_bundle),
            expected_revision=scorecard["revision"],
            expected_identities=scorecard["packet_identities"],
            configuration_path=cfg_path if cfg_path.is_file() else None,
        )
        portable = scorecard["portable_bundle"]
        if native_execution is not None and "packet_memory_sha256" in portable:
            if portable["packet_memory_sha256"] != native_execution["packet_memory_sha256"]:
                raise ValueError("ordered packet byte operations differ between Stage 0 and the portable Sail trace")
            scorecard["ready_locally"].append("q25dd_packet_memory_matches_portable_sail")
    if args.json:
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    else:
        print(
            f"ok holdfast readiness: {scorecard['revision'][:7]} "
            f"(toolchain consistent={scorecard['cross_bundle_toolchain_consistent']}, "
            f"primetime_ready={scorecard['primetime_ready']})"
        )
        print(f"  ready locally: {', '.join(scorecard['ready_locally'])}")
        print(f"  development route receipts: {scorecard['development_route']['status']}")
        print(f"  pending hosted CI: {', '.join(scorecard['pending_verifiedos_hosted_ci'])}")
        print(f"  pending FreeHold: {', '.join(scorecard['pending_verifiedos_producers'])}")
        print(f"  pending HoldFast: {', '.join(scorecard['pending_holdfast_producers'])}")
    return 0


def _sha256_hex(raw: bytes) -> str:
    import hashlib

    return hashlib.sha256(raw).hexdigest()


def _active_q25ba_report(root: Path) -> tuple[str, str, str]:
    from vos import holdfast_pin_replay

    pin = holdfast_pin.load_pin(root)
    pin_revision = pin.get("revision")
    if not isinstance(pin_revision, str) or holdfast_pin._HEX40_RE.fullmatch(pin_revision) is None:
        raise ValueError("invalid active HoldFast pin revision")
    revision, manifest_path, manifest, _, _, _ = holdfast_pin_replay._resolve_baseline_bundle(
        root / holdfast_pin.EVIDENCE_REL, pin, "q25ba",
    )
    if holdfast_pin._HEX40_RE.fullmatch(revision) is None:
        raise ValueError("invalid Q25ba protected-entry producer revision")
    verification = holdfast_pin_replay._bundle_member_json(
        manifest_path.parent, manifest, "handoff-verify.json",
    )
    if verification.get("status") != "matched" or verification.get("git_revision") != revision:
        raise ValueError("Q25ba handoff verification does not match the protected-entry producer")
    protected = verification.get("protected_entry")
    digest = protected.get("report_sha256") if isinstance(protected, dict) else None
    report_entry = manifest["files"].get("protected-entry-report.json")
    if (not isinstance(digest, str) or holdfast_pin._HEX64_RE.fullmatch(digest) is None
            or not isinstance(report_entry, dict) or report_entry.get("sha256") != digest):
        raise ValueError("Q25ba protected-entry report digest differs between the manifest and handoff verification")
    return pin_revision, revision, digest


def _cmd_packet_package(root: Path, args: argparse.Namespace) -> int:
    if (args.history_dir is None) != (args.simulator is None):
        raise ValueError("use --history-dir and --simulator together")
    if args.guard_dir is not None and args.history_dir is None:
        raise ValueError("--guard-dir requires --history-dir and --simulator")
    if args.history_dir is not None and not (args.active_q25ba and args.compose_dir and args.encoding_table):
        raise ValueError("translated runs require --active-q25ba, --compose-dir and --encoding-table")
    if args.encoding_table is not None and not (args.active_q25ba and args.compose_dir):
        raise ValueError("--encoding-table requires --active-q25ba and --compose-dir")
    protected_dir = Path(args.protected_dir)
    if not protected_dir.is_absolute():
        protected_dir = root / protected_dir
    cfg_path = Path(args.configuration)
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    cfg_bytes = cfg_path.read_bytes()
    call_layout_bytes = (root / composition_packet.CALL_LAYOUT_REL).read_bytes()

    report_path = protected_dir / "report.json"
    report_bytes = report_path.read_bytes()
    report_sha = _sha256_hex(report_bytes)
    expected_revision = args.expected_revision
    pin_revision = None
    if args.active_q25ba:
        pin_revision, producer_revision, expected_sha = _active_q25ba_report(root)
        if expected_revision is not None and expected_revision != producer_revision:
            raise ValueError("expected revision differs from the active Q25ba protected-entry producer")
        if report_sha != expected_sha:
            raise ValueError("local protected-entry report SHA-256 differs from the active Q25ba replay")
        if (args.compose_dir and not args.history_dir
                and holdfast_handoff_census.requires_packet_handoff(producer_revision)):
            raise ValueError("active packet composition requires --history-dir and --simulator")
        if (args.compose_dir
                and holdfast_handoff_census.requires_packet_storage(producer_revision) != (args.guard_dir is not None)):
            raise ValueError("--guard-dir must accompany exactly the guard branch replays")
        if not args.compose_dir:
            holdfast_packet_entry.replay(report_path, expected_sha, producer_revision, call_layout=call_layout_bytes)
        expected_revision = producer_revision

    stream, report = composition_packet.extract_protected_stream(
        protected_dir,
        expected_revision=expected_revision,
        report_bytes=report_bytes,
    )
    cfg_sha = _sha256_hex(cfg_bytes)
    if pin_revision is not None and report["producers"]["configuration"]["sha256"] != cfg_sha:
        raise ValueError("target configuration SHA-256 differs from the active Q25ba protected-entry replay")
    elf_checks: list[tuple[Path, int]] = []
    for case_name in ("overlap", "short", "truncated"):
        elf_path = protected_dir / f"{case_name}.elf"
        case_obj = report["cases"].get(case_name, {})
        guard_pc = case_obj.get("guard_pc")
        if elf_path.is_file() and isinstance(guard_pc, int):
            elf_checks.append((elf_path, guard_pc))

    base = int(args.base, 0) if args.base is not None else (0x80100000 if args.history_dir else 0x80000000)
    check_bases = tuple(int(raw, 0) for raw in (args.check_base or ()))
    if not check_bases:
        check_bases = (base + 0x100000, base + 0x400000)

    assembled = composition_packet.assemble_standalone(
        stream,
        base=base,
        check_placements=check_bases,
        configuration_path=cfg_path,
        elf_checks=elf_checks,
    )

    rev = str(report["producer_revision"])
    comp_bytes = (protected_dir / "packet_component.c").read_bytes()
    pre_bytes = (protected_dir / "compiler" / "packet_component.i").read_bytes()
    asm_bytes = (protected_dir / "compiler" / "packet_component.s").read_bytes()
    for raw, field in ((comp_bytes, "component_sha256"), (pre_bytes, "preprocessed_sha256"),
                       (asm_bytes, "component_assembly_sha256")):
        if _sha256_hex(raw) != report[field]:
            raise ValueError(f"protected-entry input changed during package construction: {field}")
    context = {
        "target": _sha256_hex(b"holdfast-packet-target:" + cfg_sha.encode("ascii")),
        "specification": _sha256_hex(f"holdfast-packet-spec:{rev}".encode("ascii")),
        "model": cfg_sha,
        "profile": cfg_sha,
        "decoder": _sha256_hex(b"verifiedos-scalar-profile-v1"),
        "dictionary": _sha256_hex(b"holdfast-packet-dictionary-v1"),
    }
    source_closure = b"holdfast-packet-source-closure:" + pre_bytes + asm_bytes
    contract_bytes = b"holdfast-packet-contract:" + comp_bytes + report_bytes
    deriv_bytes = b"holdfast-packet-derivation-pending:" + report_bytes
    corr_bytes = b"holdfast-packet-correspondence:" + report_bytes + asm_bytes
    deriv_sha = _sha256_hex(deriv_bytes)
    corr_sha = _sha256_hex(corr_bytes)
    proofs = {
        "derivation_template": {"sha256": deriv_sha, "bytes": len(deriv_bytes)},
        "correspondence": {"sha256": corr_sha, "bytes": len(corr_bytes)},
        "hyperproperties": [],
    }
    if args.compose_dir:
        receipt = composition_packet.compose_and_verify_fixed_package(
            root,
            assembled,
            report=report,
            configuration_path=cfg_path,
            compose_dir_rel=args.compose_dir,
            context=context,
            call_layout_bytes=call_layout_bytes,
            source_closure_bytes=source_closure,
            contract_bytes=contract_bytes,
            proofs=proofs,
            proof_objects={deriv_sha: deriv_bytes, corr_sha: corr_bytes},
        )
    else:
        receipt = composition_packet.export_fixed_package(
            assembled,
            report=report,
            context=context,
            call_layout_bytes=call_layout_bytes,
            source_closure_bytes=source_closure,
            contract_bytes=contract_bytes,
            proofs=proofs,
        )

    receipt["protected_report_sha256"] = report_sha
    if pin_revision is not None:
        receipt["q25ba_pin_revision"] = pin_revision
        if args.compose_dir:
            from vos import composition_packet_receipt, fixed_composition
            from vos.atomic import atomic_path

            directory = fixed_composition.store_path(root, args.compose_dir)
            with atomic_path(directory / "packet-package.json") as pending:
                pending.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
                verified = composition_packet_receipt.verify_active(
                    root, pending, protected_dir, encoding_table=args.encoding_table,
                    history_dir=args.history_dir, guard_dir=args.guard_dir, simulator=args.simulator,
                )
            with atomic_path(directory / "verification.json") as pending:
                pending.write_text(json.dumps(verified, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(
            f"ok packet-package: {receipt['rx_bytes']} RX bytes, "
            f"raw_entry_excluded={receipt['raw_entry_excluded_from_exports']}, "
            f"production_admission={receipt['production_admission']}"
        )
    return 0


def _cmd_native_ir(root: Path, args: argparse.Namespace) -> int:
    from vos import holdfast_native_replay

    if args.ir_dir is not None:
        if any(value is not None for value in (args.prepared_pilot, args.prepared_native, args.prepared_native_sha256)):
            raise ValueError("prepared inputs cannot be combined with --ir-dir")
        staged = holdfast_native_replay.recheck(root, args.ir_dir)
    else:
        staged = holdfast_native_replay.stage(
            root, _resolve_holdfast_path(root, args.holdfast), prepared_pilot=args.prepared_pilot,
            prepared_native=args.prepared_native, prepared_native_sha256=args.prepared_native_sha256,
        )
    if args.writer_simulator is not None:
        from vos import holdfast_native_ir, holdfast_native_writer

        work = args.ir_dir or Path(str(staged["native_work"]))
        optimizer = holdfast_native_ir._json((work / "native-opt.json").read_bytes(), "optimizer")
        probes = optimizer["translation_validation"]["probes"]
        writer = probes["copy_service"]["pipeline"]["relocations"]["write_u32"]
        nested = probes["first_slice"]["pipeline"]["relocations"]["nested_text"]
        staged["writer_traces_sha256"], staged["nested_trace_sha256"] = holdfast_native_writer.compare(
            root, args.writer_simulator, writer, nested,
        )
    print(json.dumps(staged, indent=2, sort_keys=True))
    return 0


def _cmd_sync(root: Path, args: argparse.Namespace) -> int:
    pin_doc = holdfast_pin.load_pin(root)
    target_rev = args.revision
    if target_rev is not None:
        repo = _resolve_holdfast_path(root, args.holdfast)
        info = holdfast_pin.inspect_holdfast(repo, pin_doc, target_rev)
        target_rev = str(info["target_revision"])
        if (
            info["reuse_toml_changed"] or info["licenses_tree_changed"] or info["menhir_fork_changed"]
        ) and not args.acknowledge_license_change:
            raise ValueError(
                "HoldFast license or Menhir fork inputs changed; pass --acknowledge-license-change"
            )
    result = holdfast_pin.sync_documents(
        root, pin_doc, revision=target_rev, dry_run=bool(args.dry_run or args.check),
    )
    if args.check and result["changed"]:
        print("FAIL pinned documents out of sync: " + ", ".join(result["changed"]), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _cmd_replay(root: Path, args: argparse.Namespace) -> int:
    from vos import holdfast_pilot, holdfast_pin_replay

    repo = _resolve_holdfast_path(root, args.holdfast)
    date_stamp = args.date or datetime.now().astimezone().strftime("%Y%m%d")
    only = tuple(args.only) if args.only else None
    staging_path = Path(args.staging_dir)
    if not staging_path.is_absolute():
        staging_path = root / staging_path
    revision = args.revision
    header, history = args.prepared_header_sha256, args.prepared_history_sha256
    pilot, replays, clight = args.prepared_pilot, args.prepared_replays_sha256, args.prepared_clight_sha256
    inventories: dict[str, str] = {}
    if args.prepared_bundle_sha256 is not None:
        if any(item is not None for item in (pilot, replays, header, history, clight)):
            raise ValueError("use --prepared-bundle-sha256 with --lane and no other prepared inputs")
        pilot = Path(args.lane) / "evidence/review"
    if clight is not None and replays is None:
        raise ValueError("--prepared-clight-sha256 requires --prepared-replays-sha256")
    if replays is not None or args.prepared_bundle_sha256 is not None:
        if pilot is None or header is not None or history is not None:
            raise ValueError("--prepared-replays-sha256 requires --prepared-pilot without individual report digests")
        pin = holdfast_pin.load_pin(root)
        base, *_ = holdfast_pin_replay._resolve_baseline_bundle(root / holdfast_pin.EVIDENCE_REL, pin, "q25ba")
        revision = holdfast_pin._git(repo, "rev-parse", "--verify", f"{revision or 'HEAD'}^{{commit}}").decode().strip()
        if args.prepared_bundle_sha256 is not None:
            inventories = holdfast_pilot.prepared_bundle(
                pilot.parent, args.prepared_bundle_sha256, base=base, target=revision,
            )
            replays, clight = inventories["replays"], inventories.get("clight")
        header, history = holdfast_pilot.prepared_replays(pilot, replays, base=base, target=revision)
    staged = holdfast_pin_replay.stage_replay(
        root,
        repo,
        target_revision=revision,
        only=only,
        date_stamp=date_stamp,
        staging_dir=staging_path,
        lane=Path(args.lane),
        compiler=Path(args.compiler),
        simulator_build_dir=Path(args.simulator_build),
        menhir_cache=Path(args.menhir_cache),
        cc=args.cc,
        acknowledge_license_change=args.acknowledge_license_change,
        allow_gallina_change=args.allow_gallina_change,
        fresh=args.fresh,
        prepared_pilot=pilot,
        prepared_header_sha256=header,
        prepared_history_sha256=history,
        prepared_clight_sha256=clight,
    )
    print(json.dumps({
        "previous_revision": staged["previous_revision"],
        "target_revision": staged["target_revision"],
        "staging_manifest": str(staging_path / "staging.json"),
        **({"prepared_native_sha256": inventories["native"]} if "native" in inventories else {}),
        "replays": staged["results"],
    }, indent=2, sort_keys=True))
    return 0


def _cmd_publish(root: Path, args: argparse.Namespace) -> int:
    from vos import holdfast_pin_replay, holdfast_staging

    paths = [root / path for path in args.staging]
    with holdfast_staging.joined(root, paths) as staging:
        summary = holdfast_pin_replay.publish_staged(root, staging, keep_staging=args.keep_staging)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_update(root: Path, args: argparse.Namespace) -> int:
    from vos import holdfast_pin_replay

    if args.from_staging is not None:
        staging = Path(args.from_staging)
        if not staging.is_absolute():
            staging = root / staging
        summary = holdfast_pin_replay.publish_staged(root, staging, keep_staging=args.keep_staging)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    date_stamp = args.date or datetime.now().astimezone().strftime("%Y%m%d")
    staging_dir = Path(args.staging_dir)
    if not staging_dir.is_absolute():
        staging_dir = root / staging_dir

    if sys.platform == "win32":
        guest_args = [
            "wsl", "-u", "root", "-e", "python3", "-B", "tools/run.py", "holdfast-pin", "replay",
            "--date", date_stamp,
            "--staging-dir", args.staging_dir,
            "--lane", args.lane,
            "--compiler", args.compiler,
            "--simulator-build", args.simulator_build,
            "--menhir-cache", args.menhir_cache,
            "--cc", args.cc,
        ]
        if args.holdfast is not None:
            guest_args.extend(["--holdfast", args.holdfast])
        if args.revision is not None:
            guest_args.extend(["--revision", args.revision])
        for scope in args.only or ():
            guest_args.extend(["--only", scope])
        if args.acknowledge_license_change:
            guest_args.append("--acknowledge-license-change")
        if args.allow_gallina_change:
            guest_args.append("--allow-gallina-change")
        if args.fresh:
            guest_args.append("--fresh")
        print("== running HoldFast replays in WSL; host will publish retained bundles", file=sys.stderr, flush=True)
        subprocess.run(guest_args, cwd=root, check=True)
        staging_manifest = staging_dir / "staging.json"
        if args.no_retain:
            staged = json.loads(staging_manifest.read_text(encoding="utf-8"))
            print(json.dumps({
                "previous_revision": staged["previous_revision"],
                "target_revision": staged["target_revision"],
                "retained": False,
                "staging_manifest": str(staging_manifest),
                "replays": staged["results"],
                "synced_documents": None,
            }, indent=2, sort_keys=True))
            return 0
        summary = holdfast_pin_replay.publish_staged(root, staging_manifest, keep_staging=args.keep_staging)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    repo = _resolve_holdfast_path(root, args.holdfast)
    only = tuple(args.only) if args.only else None
    summary = holdfast_pin_replay.run_update(
        root,
        repo,
        target_revision=args.revision,
        only=only,
        date_stamp=date_stamp,
        staging_dir=staging_dir,
        lane=Path(args.lane),
        compiler=Path(args.compiler),
        simulator_build_dir=Path(args.simulator_build),
        menhir_cache=Path(args.menhir_cache),
        cc=args.cc,
        retain=not args.no_retain,
        keep_staging=args.keep_staging,
        acknowledge_license_change=args.acknowledge_license_change,
        allow_gallina_change=args.allow_gallina_change,
        fresh=args.fresh,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _add_replay_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--holdfast", help="path to HoldFast repository (defaults to sibling HoldFast)")
    parser.add_argument("--revision", help="target HoldFast commit/ref (defaults to HEAD)")
    parser.add_argument("--date", help="YYYYMMDD bundle date suffix (defaults to today)")
    parser.add_argument("--only", action="append", choices=holdfast_pin.REPLAY_KINDS,
                        help="replay only these pilot cases (repeatable)")
    parser.add_argument("--staging-dir", metavar="DIR", default="out/holdfast-pin-staging",
                        help="directory for bundle members and staging.json")
    parser.add_argument("--lane", metavar="DIR", default="/root/build/holdfast-pin-update",
                        help="native guest replay working directory")
    parser.add_argument(
        "--compiler", metavar="PATH", help="qualified contained compiler executable",
        default=holdfast_pin.DEFAULT_REPLAY_COMPILER,
    )
    parser.add_argument("--simulator-build", metavar="DIR", default="/root/build/q25b-simulator-1125/build",
                        help="directory containing the built simulator")
    parser.add_argument("--menhir-cache", metavar="DIR", default="/root/build/holdfast-menhir-fork",
                        help="directory containing the pinned Menhir fork archive")
    parser.add_argument("--cc", metavar="PATH", default="/usr/bin/aarch64-linux-gnu-gcc-15",
                        help="AArch64 C compiler executable")
    parser.add_argument("--acknowledge-license-change", action="store_true",
                        help="acknowledge reviewed changes to licensing or the Menhir fork")
    parser.add_argument("--allow-gallina-change", action="store_true",
                        help="allow reviewed Gallina changes during replay")
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="force full HoldFast replays even when scope inputs are unchanged",
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `run.py holdfast-pin`."""
    parser = argparse.ArgumentParser(
        prog="run.py holdfast-pin",
        suggest_on_error=True,
        description=__doc__,
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_status = sub.add_parser("status", help="compare current pin against a local HoldFast checkout")
    p_status.add_argument("--holdfast", help="path to HoldFast repository (defaults to sibling HoldFast)")
    p_status.add_argument("--revision", help="target HoldFast commit/ref (defaults to HEAD)")
    p_status.add_argument("--json", action="store_true", help="emit JSON status report")

    p_stage0 = sub.add_parser("stage0", help="reduce the Q35d slot cases on the private canonical term")
    p_stage0.add_argument("--term", type=Path, required=True, help="absolute guest strict-candidate directory")

    sub.add_parser("check", help="validate tools/holdfast-pin.json, retained bundles, and pinned docs")

    p_readiness = sub.add_parser(
        "readiness",
        help="independently verify cross-bundle toolchain consistency and open primetime gates",
    )
    p_readiness.add_argument("--json", action="store_true", help="emit JSON readiness scorecard")
    p_readiness.add_argument("--switch-cuts", action="store_true",
                             help="interrupt the local interpreter before every protected packet retirement")
    p_readiness.add_argument("--switch-simulator", type=Path,
                             help="with --switch-cuts, compare the switch blocks on the packet Sail simulator")
    p_readiness.add_argument(
        "--portable-bundle",
        help="also verify an exported HoldFast portable handoff bundle directory offline",
    )

    p_pkg = sub.add_parser(
        "packet-package",
        help="assemble, scalar-profile-check, and export a fixed package for protected packet code",
    )
    p_pkg.add_argument("--protected-dir", required=True, help="protected-entry build/bundle directory")
    p_pkg.add_argument("--encoding-table", type=Path, help="HoldFast dialect table for the active component")
    p_pkg.add_argument("--configuration", metavar="FILE", default="model/config/verifiedos.json",
                       help="target memory map configuration")
    p_pkg.add_argument("--expected-revision", help="optional expected 40-char HoldFast producer revision")
    p_pkg.add_argument(
        "--active-q25ba", action="store_true",
        help="require the exact protected report, ELFs and traces verified by the active Q25ba replay",
    )
    p_pkg.add_argument("--history-dir", type=Path, help="original all-exit protected ELF directory")
    p_pkg.add_argument("--guard-dir", type=Path, help="original ELF directory for every conditional guard refusal")
    p_pkg.add_argument("--simulator", type=Path, help="qualified Sail simulator for translated executions")
    p_pkg.add_argument("--base", help="primary FirstClass base address (default 0x80100000 with --history-dir)")
    p_pkg.add_argument("--check-base", action="append", help="translated FirstClass placement base (repeatable)")
    p_pkg.add_argument(
        "--compose-dir",
        help="directory under out/ for CAS and composed ELF. With --active-q25ba also stage the independently checked receipts",
    )
    p_pkg.add_argument("--json", action="store_true", help="emit JSON package receipt")

    p_ir = sub.add_parser("native-ir", help="replay Q25dd and stage independently checked native IR observations")
    ir_source = p_ir.add_mutually_exclusive_group()
    ir_source.add_argument("--holdfast", help="path to the local HoldFast repository (defaults to sibling HoldFast)")
    ir_source.add_argument("--ir-dir", type=Path, help="compare existing guest IR exports with the active receipt")
    p_ir.add_argument("--prepared-pilot", type=Path,
                      help="take both schema 2 clients and slot proof inputs from the active Q25ba pilot directory")
    p_ir.add_argument("--prepared-native", type=Path,
                      help="reuse reviewed Stage 0 qualifications and exact frame proofs alongside --prepared-pilot")
    p_ir.add_argument("--prepared-native-sha256",
                      help="reviewed SHA-256 of the revision and ordered native file checksums")
    p_ir.add_argument("--writer-simulator", type=Path, help="execute the linked Stage 0 word writer on qualified Sail")

    p_sync = sub.add_parser("sync", help="rewrite pinned HoldFast URLs and pin lines in pinned docs")
    p_sync.add_argument("--revision", help="override target HoldFast commit/ref")
    p_sync.add_argument("--holdfast", help="path to HoldFast repository when checking --revision")
    p_sync.add_argument("--acknowledge-license-change", action="store_true",
                        help="acknowledge reviewed changes to licensing or the Menhir fork")
    p_sync.add_argument("--dry-run", action="store_true",
                        help="show which documents would change without writing them")
    p_sync.add_argument("--check", action="store_true", help="exit nonzero if any document would change")

    p_replay = sub.add_parser("replay", help="run Q35, Q25ba, and Q25bb replays in WSL and stage bundles")
    _add_replay_flags(p_replay)
    p_replay.add_argument("--prepared-bundle-sha256",
                          help="verify LANE/evidence/bundle.json and reuse its reviewed replay groups")
    p_replay.add_argument(
        "--prepared-pilot", type=Path,
        help="check prepare-freehold output from the selected guest lane, including its original run artifacts",
    )
    p_replay.add_argument(
        "--prepared-replays-sha256",
        help="with --prepared-pilot, verify the combined prepare-freehold --with-replays index and both reports",
    )
    p_replay.add_argument(
        "--prepared-clight-sha256",
        help="with the replay index, verify the five supplemental Clight reports in LANE/evidence",
    )
    p_replay.add_argument(
        "--prepared-header-sha256",
        help="with --prepared-pilot, check the separately reviewed packet-header.json beside the pilot directory",
    )

    p_replay.add_argument(
        "--prepared-history-sha256",
        help="with --prepared-pilot, check protected-history.json beside the pilot and the original Sail runs",
    )

    p_publish = sub.add_parser("publish", help="publish staged replay bundles on the host and sync pin/docs")
    p_publish.add_argument("--staging", required=True, action="append",
                           help="replay manifest (repeat to join all three scopes from one staging directory)")
    p_publish.add_argument("--keep-staging", action="store_true", help="keep staging directory under out/")

    p_update = sub.add_parser(
        "update",
        help="run Q35, Q25ba, and Q25bb replays in WSL, publish bundles on host, and sync pin metadata/docs",
    )
    _add_replay_flags(p_update)
    p_update.add_argument("--no-retain", action="store_true", help="run replays without publishing bundles")
    p_update.add_argument("--keep-staging", action="store_true", help="keep staging directory under out/")
    p_update.add_argument("--from-staging", help="publish an existing staging.json without rerunning WSL")

    args = parser.parse_args(argv)
    root = find_root()
    try:
        if args.subcommand == "status":
            return _cmd_status(root, args)
        if args.subcommand == "stage0":
            from vos import q35d

            print(json.dumps(q35d.stage(root, args.term), indent=2, sort_keys=True))
            return 0
        if args.subcommand == "check":
            return _cmd_check(root)
        if args.subcommand == "readiness":
            return _cmd_readiness(root, args)
        if args.subcommand == "packet-package":
            return _cmd_packet_package(root, args)
        if args.subcommand == "native-ir":
            return _cmd_native_ir(root, args)
        if args.subcommand == "sync":
            return _cmd_sync(root, args)
        if args.subcommand == "replay":
            return _cmd_replay(root, args)
        if args.subcommand == "publish":
            return _cmd_publish(root, args)
        return _cmd_update(root, args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
