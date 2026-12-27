# SPDX-License-Identifier: Apache-2.0
"""Focused Sail controls for the [live resident clients](storage_resident_join.py)."""

import subprocess
from pathlib import Path
from typing import Any

from vos import compiler_diff, compiler_provenance, image, receipts, shared_simulator, trace
from vos import storage_resident_join as resident
from vos.storage_target_join import EXCHANGE, PLACEMENT, PROFILE


def _control(work: Path, case: str, product: resident.Product, simulator: Path, profile: Path) -> dict[str, Any]:
    elf = work / "control.elf"
    image.write_elf(elf, product.sections, product.symbols, product.entry)
    identity = receipts.digest(elf)
    log = work / "control.log"
    refusal = case != "reacquire"
    args = [str(simulator), "--config", str(profile), "--inst-limit", "8000000", "--trace-commit", str(elf)]
    with log.open("wb") as output:
        process = subprocess.run(args, cwd=work, stdout=output, stderr=subprocess.STDOUT, timeout=300, check=False)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 1024))
        result, code, _ = compiler_diff.htif_verdict(stream.read().decode(), process.returncode)
    if ((result, code) != (("fail", 91) if refusal else ("pass", 0))
            or process.returncode != int(refusal) or receipts.digest(elf) != identity):
        raise ValueError(f"{case}: wrong terminal or changed ELF")
    observer = resident.Observer(product)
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
    if refusal:
        if (not rejected or observer.counts["edge_digest"] != 1 or observer.counts["refuse"] != 1
                or observer.counts[resident._DIGEST] or observer.counts["done"]):
            raise ValueError(f"{case}: imported digest was not refused before crypto entry")
    else:
        try:
            observer.finish()
        except ValueError as error:
            if (str(error) != "common owner writes during resident reads" or
                    [w["common_stores"] for w in observer.windows] != [resident._ROUNDS, 2 * resident._ROUNDS]):
                raise
        else:
            raise ValueError("reacquisition control survived")
    return {"case": case, "elf_sha256": identity, "htif_exit": code, "trace_digest": digest.hexdigest(),
            "retired": instructions, "owner_source_sha256": product.source_sha256,
            "live_digests": observer.counts[resident._DIGEST], "windows": observer.windows,
            "detected_by": "switcher" if refusal else "common write observation"}


def run(root: Path, work: Path, compiler: Path, simulator: Path, receipt: Path,
        build_source: Path | None = None) -> dict[str, Any]:
    """Run only the controls. The shared roster boot supplies the successful trace."""
    storage = root / "components/storage"
    paths = [root / PROFILE, root / PLACEMENT, root / EXCHANGE / "crypto.json",
             root / EXCHANGE / "manifest.json", storage / "test/resident_imports.s",
             storage / "test/resident_pio_target.c", storage / "test/resident_exchange.h",
             *(storage / "include").glob("*.h"),
             *(storage / f"src/{name}.c" for name in ("storage_publish", "typed_entry", "resident_reads",
                                                       "storage_typed_pio", "crypto_core")),
             *(root / f"tools/vos/{name}.py" for name in ("storage_resident_join", "storage_resident_controls",
                                                           "storage_target_join", "copy_switch", "asm", "image",
                                                           "copy_activation", "compiler_diff", "trace"))]

    def inputs() -> dict[str, str]:
        return {p.relative_to(root).as_posix(): receipts.digest(p) for p in paths}

    bound = inputs()
    producer = compiler_provenance.read(compiler, root / compiler_provenance.LOCK)
    shared_simulator.read(root, simulator, receipt, build_source)
    sim, build = receipts.digest(simulator), receipts.digest(receipt)
    cases = []
    for name in ("slot", "length", "output", "reacquire"):
        target = resident.build(root, work / name, compiler, base=0x80600000, control=name)
        cases.append(_control(work / name, name, target, simulator, root / PROFILE))
    if (inputs() != bound or compiler_provenance.read(compiler, root / compiler_provenance.LOCK) != producer
            or receipts.digest(simulator) != sim or receipts.digest(receipt) != build):
        raise ValueError("resident control inputs changed")
    return {"scope": "two-instance protected resident refusal controls", "inputs": bound,
            "compiler": producer[0], "simulator_sha256": sim, "build_receipt_sha256": build,
            "cases": cases, "native_successor_lookup": True, "production_admission": False}
