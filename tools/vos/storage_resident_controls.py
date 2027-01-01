# SPDX-License-Identifier: Apache-2.0
"""Focused Sail controls for the [live resident clients](storage_resident_join.py)."""

import hmac
import json
import os
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

from vos import (
    assembly_sources,
    compiler_diff,
    compiler_provenance,
    fixed_composition,
    image,
    receipts,
    shared_simulator,
    simulator_build,
    storage_resident_pio,
    storage_resident_publication,
    storage_resident_tree,
    trace,
)
from vos import storage_resident_join as resident
from vos.storage_target_join import EXCHANGE, PLACEMENT, PROFILE


def _control(work: Path, case: str, product: resident.Product, simulator: Path, profile: Path,
             *, traffic: bool = False, reclaim_root: Path | None = None,
             repairs: list[storage_resident_publication.Cut] | None = None,
             selection: tuple[int, int] | None = None) -> dict[str, Any]:
    elf = work / "control.elf"
    image.write_elf(elf, product.sections, product.symbols, product.entry)
    identity = receipts.digest(elf)
    log = work / "control.log"
    if product.device:
        profile = work / "resident-device.json"
        profile.write_bytes(product.device[2])
    refusal = case in ("slot", "length", "output")
    limit = "160000000" if product.trees and selection is None else "8000000"
    args = [str(simulator), "--config", str(profile), "--inst-limit", limit, "--trace-commit", str(elf)]
    with log.open("wb") as output:
        process = subprocess.run(args, cwd=work, stdout=output, stderr=subprocess.STDOUT, timeout=600, check=False)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 1024))
        result, code, _ = compiler_diff.htif_verdict(stream.read().decode(), process.returncode)
    expected_code = 91 if refusal else 92 if case == "delayed" else 0
    if ((result, code) != ("fail" if expected_code else "pass", expected_code)
            or process.returncode != int(bool(expected_code)) or receipts.digest(elf) != identity):
        raise ValueError(f"{case}: unexpected terminal {(result, code, process.returncode)} or changed ELF")
    if product.redo:
        observer = resident.RedoObserver(product, case)
    elif selection is not None:
        observer = resident.CheckpointObserver(product, selection)
    elif reclaim_root is not None:
        observer = resident.SweepObserver(product, reclaim_root, delayed=case == "delayed")
    else:
        observer = resident.PairedObserver(product) if traffic else resident.Observer(product)
    digest = trace.CommitDigest()
    instructions = 0
    rejected = False
    with log.open(encoding="utf-8") as lines:
        for line in lines:
            parsed = trace.parse_commit_line(line)
            if parsed is None:
                if line[:2] in ("I ", "T ", "R ", "W ", "X ", "C ", "S "):
                    raise ValueError("malformed control trace")
                continue
            kind, order, fields, normalized = parsed
            digest.add(normalized)
            if kind == "I":
                instructions += 1
                label = observer.labels.get(fields[0])
                if refusal and label == "edge_digest":
                    slot = observer.registers[11]
                    length = observer.registers[13]
                    output_grant = observer.registers[14]
                    if (slot != (0, int(case == "slot")) or length != (0, 39 + int(case == "length"))
                            or output_grant[0] != int(case != "output")):
                        raise ValueError(f"{case}: injection missed the requested edge")
                if refusal and label == "report":
                    if observer.registers[10] != (0, 91):
                        raise ValueError("wrong switch refusal")
                    rejected = True
            if not rejected:
                observer.feed(kind, order, fields)
    extra = {}
    if refusal:
        if (not rejected or observer.counts["edge_digest"] != 1 or observer.counts["refuse"] != 1
                or observer.counts[resident._DIGEST] or observer.counts["done"]):
            raise ValueError(f"{case}: imported digest was not refused before crypto entry")
    elif product.redo or selection is not None or case in ("clean", "delayed"):
        checked = observer.finish()
        if product.redo:
            extra["redo"] = checked["redo"]
            if repairs is None or product.device is None:
                raise ValueError("missing repair reference")
            volumes = tuple(tree[-storage_resident_tree.VOLUME:] for tree in product.trees)
            delivered = tuple(row["payload_bytes"] for row in checked["redo"])
            steps, final = storage_resident_publication.target_repair(
                checked["repair_events"], product.device[0], product.entry + resident._READBACK, repairs,
                volumes, delivered)
            extra["target_repair"] = steps
            if case == "redo":
                if final is None or final != repairs[-1].medium:
                    raise ValueError("target repair differs from uninterrupted publication")
                storage_resident_publication.recover(work.parent / "publisher", final, (3, 3), 3)
                extra["cold_reopen"] = True
        if selection is not None:
            extra["selections"] = checked["selections"]
        if product.device:
            if profile.read_bytes() != product.device[2]:
                raise ValueError("changed resident device profile")
            extra["device_profile_sha256"] = receipts.digest(profile)
            extra["device_blocks"] = checked["device_blocks"]
        if reclaim_root is not None:
            extra["sweep"] = checked["sweep"]
    else:
        if traffic:
            counts = [12, 12] if case == "counter" else [6, 6]
        else:
            counts = [resident._ROUNDS, 2 * resident._ROUNDS]
        try:
            observer.finish()
        except ValueError as error:
            if (str(error) != "common owner writes during resident reads" or
                    [w["common_stores"] for w in observer.windows] != counts):
                raise
        else:
            raise ValueError(f"{case} control survived")
    detector = {"clean": None, "delayed": "stored alias check"}.get(case,
                                                                  "switcher" if refusal else "common write observation")
    if selection is not None:
        detector = None if case == "clean" else "checkpoint selection"
    if product.redo:
        detector = {"redo": None, "redo-manifest": "protected manifest verification",
                    "redo-user-extent": "protected extent opening"}.get(
            case, "protected frame verification")
    return {**extra, "case": case, "elf_sha256": identity, "htif_exit": code, "trace_digest": digest.hexdigest(),
            "retired": instructions, "owner_source_sha256": product.source_sha256,
            "live_digests": observer.counts[resident._DIGEST], "windows": observer.windows,
            "detected_by": detector}


def _recovery_cases(product: resident.Product, profile: Path) -> list[tuple[str, resident.Product, tuple[int, int]]]:
    """Change durable copies independently of their native publication and compiled consumer."""
    start = storage_resident_tree.CHECKPOINT_SECTOR * storage_resident_tree.SECTOR
    span = storage_resident_tree.CHECKPOINT_SPAN
    checkpoint = storage_resident_tree.CHECKPOINT
    result: list[tuple[str, resident.Product, tuple[int, int]]] = [("clean", product, (1, 1))]
    for name, offsets, expected in (
        ("primary", ((184,), (checkpoint,)), (2, 2)),
        ("mirror", ((span + checkpoint,), (span + 184,)), (1, 1)),
        ("system-loss", ((0, span + 256), ()), (0, 1)),
        ("user-loss", ((), (128, span + checkpoint)), (1, 0)),
        ("padding", ((span - 1,), (span - 1, 2 * span - 1)), (2, 0)),
    ):
        altered = []
        for tree, damage in zip(product.trees, offsets, strict=True):
            data = bytearray(tree)
            for offset in damage:
                data[start + offset - storage_resident_tree.VOLUME] ^= 1
            altered.append(bytes(data))
        trees = tuple(altered)
        case = replace(product, trees=trees, device=storage_resident_pio.device(profile, trees))
        result.append((name, case, expected))
    # The durable transaction still authenticates. Request its missing successor.
    sections = []
    for section in product.sections:
        if section.name in (".storage.0.0", ".storage.1.0"):
            data = bytearray(section.data)
            if int.from_bytes(data[480:488], "little") != 3:
                raise ValueError("wrong admitted generation")
            data[480] = 4
            sections.append(replace(section, data=bytes(data)))
        else:
            sections.append(section)
    result.append(("behind", replace(product, sections=tuple(sections)), (0, 0)))
    return result


def _compare_reuse(cases: list[dict[str, Any]]) -> None:
    """Check the
    [paired retirement difference](../../docs/implementation/contracts/resident-object-reads.md#authenticated-reads-through-physical-reuse).
    """
    delayed, complete = cases
    if ((delayed["case"], complete["case"]) != ("delayed", "clean") or
            (delayed["htif_exit"], complete["htif_exit"]) != (92, 0) or
            len(complete["windows"]) != 2 or not complete["device_blocks"] or
            any(delayed[name] != complete[name] for name in (
                "owner_source_sha256", "device_profile_sha256", "device_blocks", "windows", "live_digests"))):
        raise ValueError("authenticated read windows or device differ before reclamation")
    held, fresh = delayed["sweep"], complete["sweep"]
    omitted, = (length for offset, length, _, _ in resident._grants(True) if offset == 0)
    expected = [resident._service(i) for i in range(2)]
    if (fresh["scanned_bytes"] - held["scanned_bytes"] != omitted or
            fresh["cleared_tags"] - held["cleared_tags"] != 2 or
            held["zeroed_bytes"] != 0 or held["reused_services"] != [] or
            fresh["zeroed_bytes"] != 2 * (expected[1] - expected[0]) or fresh["reused_services"] != expected):
        raise ValueError("resident sweep difference does not match the delayed holder")


def _readback_cases(product: resident.Product, profile: Path,
                    probes: dict[str, tuple[bytes, tuple[int, int]]]) -> list[tuple[str, resident.Product, tuple[int, int]]]:
    volume = storage_resident_tree.VOLUME
    start = storage_resident_tree.CHECKPOINT_SECTOR * storage_resident_tree.SECTOR
    span = storage_resident_tree.CHECKPOINT_SPAN

    def selection(slot: int, generation: int, tree: bytes) -> int:
        if generation != 3:
            return 0
        # Use the cold native recovery result and the publisher's exact replacement bytes.
        wanted = product.trees[slot][start - volume:start + span - volume]
        for index in (1, 2):
            at = start + (index - 1) * span - volume
            if tree[at:at + span] == wanted:
                return index
        raise ValueError("missing recovered replacement checkpoint")

    cases: list[tuple[str, resident.Product, tuple[int, int]]] = []
    for name, (medium, generations) in probes.items():
        if len(medium) != 2 * volume:
            raise ValueError("incomplete publication readback")
        trees = tuple(tree[:-volume] + medium[i * volume:(i + 1) * volume] for i, tree in enumerate(product.trees))
        variant = replace(product, trees=trees, device=storage_resident_pio.device(profile, trees))
        expected = (selection(0, generations[0], trees[0]), selection(1, generations[1], trees[1]))
        if name == "published":
            if variant != product or expected != (1, 1):
                raise ValueError("final publication differs from the native successor")
            cases.extend(_recovery_cases(variant, profile))
        else:
            cases.append((name, variant, expected))
    return cases


def _redo_cases(product: resident.Product, profile: Path,
                probe: tuple[bytes, tuple[int, int]]) -> dict[str, resident.Product]:
    """Read the committed frame without granting either client the home leaf."""
    medium, generations = probe
    volume = storage_resident_tree.VOLUME
    if not product.redo or generations != (3, 3) or len(medium) != 2 * volume:
        raise ValueError("missing two-volume interrupted replacement")
    keys = next(section.data for section in product.sections if section.name == ".storage.fixture")
    variants = {}
    frame_at = storage_resident_tree.REDO_SECTOR * storage_resident_tree.SECTOR
    frame_mac = frame_at + storage_resident_tree.FRAME_BYTES
    extent_at = storage_resident_tree.EXTENT_SECTOR * storage_resident_tree.SECTOR
    for name, changes in (
        ("redo", (None, None)),
        ("redo-ciphertext", (frame_at + 96, frame_at + 96)),
        ("redo-mac", (frame_mac, frame_mac)),
        ("redo-manifest", (None, None)),
        ("redo-system-mac", (frame_mac, None)),
        ("redo-user-extent", (None, extent_at)),
    ):
        trees = []
        for slot, (original, damage) in enumerate(zip(product.trees, changes, strict=True)):
            data = bytearray(medium[slot * volume:(slot + 1) * volume])
            prefix = original[:-volume]
            if damage is not None:
                data[damage] ^= 1
            if name == "redo-manifest":
                # Public test key. Keep a valid checkpoint MAC but commit to a different manifest.
                start = storage_resident_tree.CHECKPOINT_SECTOR * storage_resident_tree.SECTOR
                end = start + storage_resident_tree.CHECKPOINT
                data[start + 184] ^= 1
                offset = slot * 384 + 88
                data[end:end + 32] = hmac.digest(keys[offset:offset + 32], data[start:end], "sha256")
                prefix = bytes(data[start:end]) + prefix[storage_resident_tree.CHECKPOINT:]
            tree = prefix + data
            storage_resident_tree.redo_records(tree)
            if (damage != frame_at + 96 and storage_resident_tree.node_request(tree, redo=True) !=
                    storage_resident_tree.node_request(original)):
                raise ValueError("redo does not recover the published replacement leaf")
            trees.append(tree)
        variants[name] = replace(product, trees=tuple(trees), device=storage_resident_pio.device(profile, tuple(trees)))
    return variants


def run(root: Path, work: Path, compiler: Path, simulator: Path, receipt: Path,
        build_source: Path | None = None, *, traffic: bool = False, reclaim: bool = False,
        authenticated: bool = False, recovery: bool = False) -> dict[str, Any]:
    """The roster supplies its own success trace. Paired readers run their own baseline."""
    if recovery and (reclaim or not authenticated):
        raise ValueError("checkpoint recovery requires --authenticated without --reclaim")
    storage = root / "components/storage"
    paths = [root / PROFILE, root / PLACEMENT, root / EXCHANGE / "crypto.json",
             root / EXCHANGE / "manifest.json", storage / "test/resident_imports.s",
             storage / "test/resident_pio_target.c", storage / "test/resident_exchange.h",
             *(storage / "include").glob("*.h"),
             *(root / name for name in assembly_sources.INPUTS),
             *(storage / f"src/{name}.c" for name in ("storage_publish", "typed_entry", "resident_reads",
                                                       "storage_typed_pio", "crypto_core")),
             *(root / f"tools/vos/{name}.py" for name in ("storage_resident_join", "storage_resident_controls",
                                                           "storage_target_join", "copy_switch",
                                                           "copy_activation", "compiler_diff", "trace"))]

    if traffic:
        paths.extend([storage / "test/resident_traffic_target.c",
                      root / "tools/vos/composition_packet.py",
                      root / "tools/vos/holdfast_packet_caller.py"])
    if reclaim:
        paths.extend([root / "tools/vos/kernel_target.py", root / "model/model/core/cap_format.sail"])
    if authenticated:
        if not traffic:
            raise ValueError("authenticated replay requires paired readers")
        paths.extend(storage_resident_tree.inputs(root))
        paths.append(compiler_provenance.q39_lock(root))
    if recovery:
        paths.append(root / "tools/vos/storage_resident_publication.py")

    def inputs() -> dict[str, str]:
        return {p.relative_to(root).as_posix(): receipts.digest(p) for p in paths}

    bound = inputs()
    lock = compiler_provenance.q39_lock(root) if authenticated else root / compiler_provenance.LOCK
    producer = compiler_provenance.read(compiler, lock)
    if authenticated and producer[0]["compiler_sha256"] != compiler_provenance.Q39_COMPILER_SHA256:
        raise ValueError("authenticated development replay requires the exact retained Q39 compiler")
    shared_simulator.read(root, simulator, receipt, build_source)
    sim, build = receipts.digest(simulator), receipts.digest(receipt)
    cases = []
    names = ("clean", *resident._TRAFFIC_DEFECTS) if traffic else ("slot", "length", "output", "reacquire")
    trees: tuple[bytes, ...] = ()
    extra: dict[str, Any] = {}
    if authenticated:
        trees, native = storage_resident_tree.publish(root, work, capture=recovery)
        extra = {"native": native, "tree_sha256": [receipts.digest_bytes(tree) for tree in trees],
                 "retained_q39_lock": True, "target_device_open": False,
                 "bootstrap_device_reads": True, "protected_node_open": True, "protected_extent_open": True}
        # The client exercises both authentication failures and a clean retry on the same pending read.
        names = ("clean",)
    if reclaim:
        names = ("delayed", "clean")
    if recovery:
        publication, probes, repairs = storage_resident_publication.run(
            work, simulator, root / PROFILE, trees, extra["native"]["publisher_sha256"])
        extra["publication"] = publication
        redo = resident._build(root, work / "transaction", compiler, lock=lock, base=0x80600000,
                               successor=None, tohost=None, paired=True, trees=trees, recovery=True, redo=True)
        target = resident._build(root, work / "selection", compiler, lock=lock, base=0x80600000,
                                 successor=None, tohost=None, paired=True, trees=trees, recovery=True)
        # Each worker retains a whole trace until observation completes.
        with ProcessPoolExecutor(max_workers=min(3, os.process_cpu_count() or 1)) as pool:
            redo_jobs = []
            for name, variant in _redo_cases(redo, root / PROFILE, probes["before-home"]).items():
                directory = work / name
                directory.mkdir()
                redo_jobs.append(pool.submit(_control, directory, name, variant, simulator, root / PROFILE,
                                             repairs=repairs))
            pending = []
            for name, variant, expected in _readback_cases(target, root / PROFILE, probes):
                directory = work / name
                directory.mkdir()
                pending.append(pool.submit(_control, directory, name, variant, simulator, root / PROFILE,
                                           selection=expected))
            for job in pending:
                result = job.result()
                print(f"Protected checkpoint case {result['case']} passed", flush=True)
                cases.append(result)
            recovered = [job.result() for job in redo_jobs]
            if (len({case["elf_sha256"] for case in recovered}) != 1 or
                    len({case["device_profile_sha256"] for case in recovered}) != len(recovered)):
                raise ValueError("wrong redo control population")
            extra["redo_cases"] = recovered
        names = ()
        if receipts.digest(work / "publisher") != extra["native"]["publisher_sha256"]:
            raise ValueError("changed cold recovery executable")
        extra.update({"checkpoint_selection_only": False, "native_repair_replayed": True,
                      "durable_redo_repair": True, "installed_writer": False})

    def build_case(name: str) -> resident.Product:
        return resident._build(root, work / name, compiler, lock=lock, base=0x80600000,
                               successor=None, tohost=None, paired=traffic, reclaim=reclaim, trees=trees,
                               control=None if name == "clean" else name)

    if authenticated and reclaim:
        # Separate trace directories and observers, with one native publication.
        with ProcessPoolExecutor(max_workers=min(2, os.process_cpu_count() or 1)) as pool:
            runs = [pool.submit(_control, work / name, name, build_case(name), simulator, root / PROFILE,
                                traffic=True, reclaim_root=root) for name in names]
            cases = [job.result() for job in runs]
        _compare_reuse(cases)
    else:
        for name in names:
            print(f"Protected resident case {name}", flush=True)
            cases.append(_control(work / name, name, build_case(name), simulator, root / PROFILE, traffic=traffic,
                                  reclaim_root=root if reclaim else None))
    if (inputs() != bound or compiler_provenance.read(compiler, lock) != producer
            or receipts.digest(simulator) != sim or receipts.digest(receipt) != build):
        raise ValueError("resident control inputs changed")
    if recovery:
        clean = next(case for case in cases if case["case"] == "clean")
        if (len({case["elf_sha256"] for case in cases[:-1]}) != 1 or
                cases[-1]["elf_sha256"] == clean["elf_sha256"] or
                cases[-1]["device_profile_sha256"] != clean["device_profile_sha256"] or
                len({case["device_profile_sha256"] for case in cases[:-1]}) != len(cases) - 1):
            raise ValueError("wrong checkpoint control population")
    elif len({case["elf_sha256"] for case in cases}) != len(cases):
        raise ValueError("resident controls require distinct compiled images")
    scope = ("paired protected same-version resident reads" if traffic
             else "two-instance protected resident refusal controls")
    if reclaim:
        scope = "paired readers through physical reuse of both service grants"
    if authenticated:
        scope += " with device reads, protected checkpoint, root and extent opening and target typed lookup"
    if recovery:
        scope = ("two-volume publication, cold native repair replay, protected checkpoint selection "
                 "and on-device repair after protected reads from committed redo")
    return {**extra, "scope": scope, "inputs": bound,
            "compiler": producer[0], "simulator_sha256": sim, "build_receipt_sha256": build,
            "cases": cases, "native_successor_lookup": not authenticated, "production_admission": False}


def paired(root: Path, lane: Path, build: Path, compiler: Path, output: str,
           build_source: Path | None = None, *, reclaim: bool = False,
           authenticated: bool = False, recovery: bool = False) -> dict[str, Any]:
    """Keep full commit logs in the private build lane and export only a verified report."""
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("resident probe requires a fresh output directory")
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    with tempfile.TemporaryDirectory(prefix="resident-", dir=lane) as temporary:
        report = run(root, Path(temporary), compiler, simulator, receipt, build_source, traffic=True,
                     reclaim=reclaim, authenticated=authenticated, recovery=recovery)
    destination.mkdir(parents=True)
    path = destination / "report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"report": output, "report_sha256": receipts.digest(path),
            "cases": len(report["cases"]) + len(report.get("redo_cases", []))}
