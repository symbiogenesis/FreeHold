# SPDX-License-Identifier: Apache-2.0
"""Replay the pinned Q25dd producer and independently observe both native IR exports."""

import shutil
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from vos import (
    env,
    holdfast_handoff_census,
    holdfast_native_ir,
    holdfast_pin,
    receipts,
    retained_evidence,
)
from vos import holdfast_pin_replay as replay


def _stage_pilot(directory: Path, expected: Mapping[str, str], work: Path) -> None:
    """Use only the native files authenticated by the selected Q25ba review."""
    names = {
        **{name: f"{client}-ir.json" for client, name in holdfast_native_ir._PILOT_CLIENTS.items()},
        "copy-slots.json": "native-slots.json", "emitted_slots.v": "emitted_slots.v",
    }
    if names.keys() != expected.keys():
        raise ValueError("active Q25ba review lacks the required native pilot inventory")
    files = {}
    for name, target in names.items():
        source = directory / name
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"missing or redirected native pilot file: {name}")
        raw = source.read_bytes()
        if receipts.digest_bytes(raw) != expected[name]:
            raise ValueError(f"native pilot bytes differ from active Q25ba review: {name}")
        files[target] = raw
    for target, raw in files.items():
        (work / target).write_bytes(raw)


def _project_inputs(work: Path, *, guarded: bool) -> None:
    """Recover inputs omitted by the CLI and preserve all exported frame certificates."""
    replay._run_holdfast_probe(
        work / "source",
        """import json, sys
from pathlib import Path
from toolchain import native_packet_replay as packet, native_service_replay as service

work = Path(sys.argv[1])
if sys.argv[2] == "guarded":
    from toolchain import native_service_observations
    (work / "extract_service.v").write_bytes(native_service_observations._EXTRACT)
else:
    for client, producer in (("first_slice", packet), ("copy_service", service)):
        program = json.loads((work / (client + "-ir.json")).read_bytes())["erased_ir"]
        (work / (client + "-frames.v")).write_bytes(producer.frame_certificate(program).unit)
(work / "observed_packet.v").write_bytes(packet._observations())
print("{}")
""",
        [str(work), "guarded" if guarded else "legacy"], env=replay._holdfast_env(work, build_root=work / "build"),
    )


def _qualify_client(
    work: Path, source: Path, variables: Mapping[str, str], revision: str, kind: str, client: str,
) -> None:
    """Keep the exact proof unit checked with each annotated export in the same invocation."""
    args = ["holdfast-parser", "check-native-ir", f"--{kind}"]
    export = holdfast_handoff_census.requires_packet_sentry(revision) and kind in ("packet", "service")
    path = work / f"{client}-frames.v"
    if export:
        if path.exists() or path.is_symlink():
            raise ValueError(f"pre-existing {kind} frame proof")
        args.extend(("--frames-output", str(path)))
    result = replay._run_holdfast_cli(source, args, env=variables)
    if result.returncode:
        raise ValueError(f"HoldFast {kind} replay failed: {result.stdout}\n{result.stderr}")
    report = holdfast_native_ir._json(result.stdout.encode(), kind)
    if export:
        frames = holdfast_native_ir._obj(report.get("frames"), f"{kind} frame certificate")
        if (report.get("accepted") is not True or path.is_symlink() or not path.is_file()
                or receipts.digest(path) != frames.get("proof_sha256")):
            raise ValueError(f"missing or mismatched {kind} frame proof")
    replay._write_json(work / f"native-{kind}.json", report)


def _stage_native(directory: Path, digest: str, revision: str, work: Path) -> None:
    """Join the reviewed producer outputs to the exact pilot exports before staging any report."""
    retained_evidence._no_links(directory)
    if not holdfast_handoff_census.requires_packet_sentry(revision):
        raise ValueError("prepared native reports require annotated frame proofs")
    names = {"native-stage0-ir.json", "first_slice-frames.v", "copy_service-frames.v"}
    names.update(f"native-{kind}.json" for kind in holdfast_native_ir._projections(revision))
    if holdfast_handoff_census.requires_packet_roundtrip(revision):
        names.add("native-opt.json")
    clients = {name: f"{client}-ir.json" for client, name in holdfast_native_ir._PILOT_CLIENTS.items()}
    inventory = [revision + "\n"]
    files = {}
    for name in sorted(names | clients.keys()):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or redirected prepared native file: {name}")
        raw = path.read_bytes()
        inventory.append(f"{receipts.digest_bytes(raw)}  {name}\n")
        if name in clients:
            if raw != (work / clients[name]).read_bytes():
                raise ValueError(f"prepared native export differs from pilot: {name}")
        else:
            files[name] = raw
    if receipts.digest_bytes("".join(inventory).encode("ascii")) != digest:
        raise ValueError("prepared native inventory differs from the reviewed digest")
    for name, raw in files.items():
        with (work / name).open("xb") as output:
            output.write(raw)


def emit(
    holdfast_repo: Path, revision: str, menhir_revision: str, work: Path, *,
    prepared: bool = False, native_staged: bool = False,
) -> None:
    """Keep the external source and intermediate representations in the native lane."""
    source, build = replay.prepare_holdfast_clone(
        holdfast_repo, revision, work, replay.DEFAULT_MENHIR_CACHE, menhir_revision,
    )
    variables = replay._holdfast_env(work, build_root=build)
    if not native_staged:
        commands = {"check-native-ir": "native-stage0-ir.json"}
        if holdfast_handoff_census.requires_packet_roundtrip(revision):
            commands["check-native-opt"] = "native-opt.json"
        for command, output in commands.items():
            run = replay._run_holdfast_cli(source, ["holdfast-parser", command], env=variables)
            if run.returncode:
                raise ValueError(f"HoldFast {command} failed ({run.returncode}):\n{run.stdout}\n{run.stderr}")
            report = holdfast_native_ir._json(run.stdout.encode(), command)
            replay._write_json(work / output, report)
    pilot = holdfast_handoff_census.requires_packet_decision(revision)
    if prepared:
        if not pilot:
            raise ValueError("prepared native inputs require a Q25ba pilot review")
    elif pilot:
        # Preserve the exact bytes sent to the proof checker. The separate
        # client exports below still have to match the pilot byte for byte.
        report = replay._run_holdfast_probe(
            source,
            "import json, sys\nfrom pathlib import Path\n"
            "from toolchain.native_slot_replay import qualify_with_inputs\n"
            "_, projection, slots = qualify_with_inputs(Path.cwd())\n"
            "Path(sys.argv[1]).write_bytes(projection)\n"
            "print(json.dumps(slots))",
            [str(work / "emitted_slots.v")], env=variables,
        )
        replay._write_json(work / "native-slots.json", report)
    elif holdfast_handoff_census.requires_slots(revision):
        slots = replay._run_holdfast_cli(source, ["holdfast-parser", "check-native-ir", "--slots"], env=variables)
        if slots.returncode:
            raise ValueError(f"HoldFast slot proof failed ({slots.returncode}):\n{slots.stdout}\n{slots.stderr}")
        replay._write_json(work / "native-slots.json", holdfast_native_ir._json(slots.stdout.encode(), "slot replay"))
    for name in ("first_slice", "copy_service"):
        client = replay._run_holdfast_probe(
            source,
            "import json, sys\nfrom pathlib import Path\n"
            "from toolchain.native_stage0_ir import lower_source_to_stage0_ir\n"
            "print(json.dumps(lower_source_to_stage0_ir(Path.cwd(), Path(sys.argv[1]))))",
            [f"examples/{name}.hf"], env=variables,
        )
        if holdfast_handoff_census.requires_native_v2(revision):
            (work / f"{name}-v1-ir.json").write_bytes(holdfast_native_ir._canonical(client) + b"\n")
            if prepared:
                continue
            export = replay._run_holdfast_cli(
                source, ["holdfast-parser", "emit-native-ir", f"examples/{name}.hf"], env=variables,
            )
            if export.returncode:
                raise ValueError(f"HoldFast native IR export failed for {name}: {export.stderr}")
            client = holdfast_native_ir._json(export.stdout.encode(), name)
        path = work / f"{name}-ir.json"
        if pilot:
            replay._write_json(path, client)
        else:
            path.write_bytes(holdfast_native_ir._canonical(client) + b"\n")

    if holdfast_handoff_census.requires_rejections(revision):
        for kind, (client, _) in holdfast_native_ir._projections(revision).items():
            if not native_staged:
                _qualify_client(work, source, variables, revision, kind, client)
            # Reapply the producer projection to the exact interpreter input.
            replay._run_holdfast_probe(
                source,
                "import json, sys\nfrom pathlib import Path\n"
                "from importlib import import_module\n"
                "module = import_module('toolchain.native_' + sys.argv[1] + '_replay')\n"
                "ir = json.loads(Path(sys.argv[2]).read_bytes())['erased_ir']\n"
                "Path(sys.argv[3]).write_bytes(module.project(ir))\n"
                "print('{}')",
                [kind, str(work / f"{client}-ir.json"), str(work / f"emitted_{kind}.v")], env=variables,
            )


def recheck(root: Path, ir_dir: Path) -> dict[str, object]:
    """Recheck both native exports against the active development receipt."""
    pin = holdfast_pin.load_pin(root)
    route = holdfast_pin.route_replays(root, pin)
    if route is None or route["revision"] != pin["revision"]:
        raise ValueError("no native IR receipt selected for the active HoldFast revision")
    ir = route["native_ir"]
    manifest = root / holdfast_pin.EVIDENCE_REL / ir["path"]
    verification = holdfast_native_ir.verify_active(root, manifest, ir["sha256"], ir_dir=ir_dir)
    result: dict[str, object] = {"verification": verification}
    if "native_execution" in route:
        record = route["native_execution"]
        result["native_execution"] = holdfast_native_ir.verify_retained_execution(
            root, root / holdfast_pin.EVIDENCE_REL / record["path"], record["sha256"], verification=verification,
        )
    return result


def stage(
    root: Path, holdfast_repo: Path, *, prepared_pilot: Path | None = None,
    prepared_native: Path | None = None, prepared_native_sha256: str | None = None,
) -> dict[str, object]:
    """Export the checked report, observations, bindings and bounded execution to the checkout."""
    if (prepared_native is None) != (prepared_native_sha256 is None) or (
        prepared_native is not None and prepared_pilot is None
    ):
        raise ValueError("use --prepared-native and --prepared-native-sha256 together with --prepared-pilot")
    pin = holdfast_pin.load_pin(root)
    inputs = holdfast_native_ir.active_inputs(root)
    if inputs["holdfast_revision"] != pin["revision"]:
        raise ValueError("active HoldFast revision changed before native replay")
    lane = env.lane_root(env.lane_of(root)) / "native-ir"
    lane.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"{pin['revision'][:7]}-", dir=lane))
    if prepared_pilot is not None:
        _stage_pilot(prepared_pilot, inputs.get("pilot_native_sha256", {}), work)
    if prepared_native is not None and prepared_native_sha256 is not None:
        _stage_native(prepared_native, prepared_native_sha256, pin["revision"], work)
    emit(holdfast_repo, pin["revision"], pin["menhir_fork_revision"], work,
         prepared=prepared_pilot is not None, native_staged=prepared_native is not None)
    return _stage_observations(root, work, inputs)


def _stage_observations(root: Path, work: Path, inputs: dict[str, Any]) -> dict[str, object]:
    """Check completed producer outputs against the active pin before retaining them."""
    revision = inputs["holdfast_revision"]
    if holdfast_pin.load_pin(root)["revision"] != revision:
        raise ValueError("active HoldFast revision changed during native replay")
    for path, digest in inputs["sources_sha256"].items():
        if receipts.digest(work / "source" / path) != digest:
            raise ValueError(f"native producer input differs from the verified Q25ba handoff: {path}")
    if holdfast_handoff_census.requires_packet_execution(revision):
        _project_inputs(work, guarded=holdfast_handoff_census.requires_packet_sentry(revision))
    report = work / "native-stage0-ir.json"
    clients = {name: (work / f"{name}-ir.json").read_bytes() for name in ("first_slice", "copy_service")}
    observed = holdfast_native_ir.observe_documents(report.read_bytes(), clients, ir_dir=work, inputs=inputs)
    observation = work / "native-observations.json"
    replay._write_json(observation, observed)
    bindings = work / "input-bindings.json"
    replay._write_json(bindings, {
        **inputs, "report_sha256": receipts.digest(report), "observations_sha256": receipts.digest(observation),
        "client_ir_sha256": observed["client_ir_sha256"],
    })
    members = [retained_evidence.Member(path, path.name) for path in (report, observation, bindings)]
    bundle = retained_evidence.produce(work, "native-ir", members, note=Path("native-ir.md"))
    checked = holdfast_native_ir.verify_active(root, bundle.manifest, bundle.sha256, ir_dir=work)
    staging = root / "out" / "holdfast-native-ir"
    staging.mkdir(parents=True, exist_ok=True)
    export = Path(tempfile.mkdtemp(prefix=f"{revision[:7]}-", dir=staging))
    target = export / "bundle"
    pending = export / "pending"
    shutil.copytree(bundle.manifest.parent, pending)
    execution = export / "execution" / "verification.json"
    replay._write_json(execution, checked)
    pending.rename(target)
    return {"staging_manifest": str(target / "manifest.json"), "staging_execution": str(execution),
            "native_work": str(work), "verification": checked}
