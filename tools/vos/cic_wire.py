# SPDX-License-Identifier: Apache-2.0
"""Replay the [native CIC wire differential](../../docs/assurance/cic-checker-qualification.md#native-wire-differential)."""

import os
import re
import subprocess
import tempfile
from pathlib import Path

from vos import proofenv, receipts

PROOF = "proofs/ProofSupport.v"
PLUGIN = "tools/cic-wire/fh_cic_wire.ml"
INPUTS = (PROOF, PLUGIN, "tools/vos/cic_wire.py", "tools/vos/cli/cic_corpus.py")
QUERY = 'Require ProofSupport.\nDeclare ML Module "fh_cic_wire".\n'
READERS = ("stored", "indexed")
CHARGES = ("decode", "pass", "work", "arena", "stack", "bytes", "sealed")


def _run(work: Path, environment: dict[str, str], *command: str) -> str:
    result = subprocess.run(command, env=environment, cwd=work, text=True,
                            encoding="utf-8", capture_output=True, timeout=120, check=False)
    if result.returncode or result.stderr:
        raise ValueError(f"{command[0]} exited {result.returncode}: "
                         f"{(result.stderr or result.stdout)[:2000]}")
    return result.stdout


def _metrics(raw: str) -> dict[str, int]:
    """Require both cost accounts and distinct commitments to each native run."""
    fields = ["declarations", "wire", "probes",
              *(f"{reader}_{charge}" for reader in READERS for charge in CHARGES)]
    record = re.fullmatch(
        r"native differential passed "
        + "".join(field + r"=([1-9][0-9]{0,7}) " for field in fields)
        + r"original=([a-f0-9]{64}) sealed=([a-f0-9]{64}) "
        r"envelope=([a-f0-9]{64}) refutation=([a-f0-9]{64})\n?", raw)
    if record is None or len(set(record.groups()[-4:])) != 4:
        raise ValueError(f"invalid CIC wire differential verdict: {raw[:300]}")
    values = dict(zip(fields, map(int, record.groups()[:-4]), strict=True))
    for reader in READERS:
        decode, step, work, arena, stack, size, sealed = (
            values[f"{reader}_{charge}"] for charge in CHARGES)
        if (work != decode + 2 * step or size != arena + 32 * stack
                or arena < values["wire"] or not decode < sealed < decode + step):
            raise ValueError(f"inconsistent {reader} CIC resource account")
    return values


def verdict(raw: str) -> str:
    """Require a unique complete verdict after both readers and controls finish."""
    _metrics(raw)
    return raw.rstrip()


def replay(root: Path) -> str:
    """Compile one module and plugin in a fresh guest directory, leaving the proof gate untouched."""
    switch = proofenv.opam_root() / proofenv.ROCQ_SWITCH
    lane = proofenv.lane_root(proofenv.lane_of(root)).resolve()
    if lane.is_relative_to(root.resolve()) or proofenv.filesystem(lane) in proofenv.CROSS_OS_FILESYSTEMS:
        raise ValueError("CIC wire replay needs guest storage outside the checkout")
    lane.mkdir(parents=True, exist_ok=True)
    sources = receipts.file_digests(root, INPUTS)
    with tempfile.TemporaryDirectory(prefix="cic-wire-", dir=lane) as tmp:
        work = Path(tmp)
        plugin = work / "fh_cic_wire"
        plugin.mkdir()
        for relative, directory in ((PROOF, work), (PLUGIN, plugin)):
            target = directory / Path(relative).name
            target.write_bytes((root / relative).read_bytes())
            if receipts.digest(target) != sources[relative]:
                raise ValueError(f"stale CIC source: {relative}")
        (plugin / "META").write_text('requires = "rocq-runtime.vernac"\n'
                                     'plugin(native) = "fh_cic_wire.cmxs"\n', encoding="utf-8")
        (work / "Replay.v").write_text(QUERY, encoding="utf-8")
        environment = {**os.environ,
                       "PATH": os.pathsep.join((str(switch / "bin"), os.environ["PATH"])),
                       "OCAMLPATH": os.pathsep.join((str(work), str(switch / "lib")))}
        rocq = str(switch / "bin/rocq")
        _run(work, environment, str(switch / "bin/ocamlfind"), "ocamlopt", "-rectypes",
             "-thread", "-shared", "-package", "rocq-runtime.vernac", "-warn-error", "+8",
             "-o", "fh_cic_wire/fh_cic_wire.cmxs", "fh_cic_wire/fh_cic_wire.ml")
        _run(work, environment, rocq, "c", "-q", "ProofSupport.v")
        material = [proofenv.ROCQ_SWITCH, *sources.values(), receipts.digest(Path(rocq)),
                    receipts.digest(work / "ProofSupport.vo")]
        identity = receipts.digest_bytes("\n".join(material).encode("ascii"))
        environment["FH_CIC_BUILD"] = identity
        result = _run(work, environment, rocq, "c", "-q", "Replay.v")
        if sources != receipts.file_digests(root, INPUTS):
            raise ValueError("CIC sources changed during replay")
        return f"{verdict(result)} build={identity}"
