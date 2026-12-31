# SPDX-License-Identifier: Apache-2.0
"""Replay the [native CIC wire differential](../../docs/assurance/cic-checker-qualification.md#native-wire-differential)."""

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from vos import proofaudit, proofenv, receipts

PROOF = "proofs/ProofSupport.v"
PLUGIN = "tools/cic-wire/fh_cic_wire.ml"
INDEPENDENT = "tools/cic-wire/bounded.ml"
TRIAL = "tools/cic-wire/Trial.v"
INPUTS = (PROOF, PLUGIN, INDEPENDENT, TRIAL, "tools/vos/cic_wire.py", "tools/vos/cli/cic_corpus.py")
ISOLATED = 'Declare ML Module "fh_cic_wire".\n'
QUERY = 'Require ProofSupport.\n' + ISOLATED
READERS = ("stored", "indexed", "shared")
CHARGES = ("decode", "pass", "work", "arena", "stack", "bytes", "sealed")
IDENTITIES = ("opaque_envelope", "controls", "original", "sealed", "envelope", "refutation")
# [Reviewed external use](../../THIRD-PARTY.md#used-by-the-build-not-conveyed).
CREDIT_LAWS = "c452fc48b1f95bf6addd821d0df08730694144a649b15f901f003d518a22dbde"


def _run(work: Path, environment: dict[str, str], *command: str) -> str:
    result = subprocess.run(command, env=environment, cwd=work, text=True,
                            encoding="utf-8", capture_output=True, timeout=120, check=False)
    if result.returncode or result.stderr:
        raise ValueError(f"{command[0]} exited {result.returncode}: "
                         f"{(result.stderr or result.stdout)[:2000]}")
    return result.stdout


def _metrics(raw: str) -> dict[str, int]:
    """Require all cost accounts and distinct commitments to each native run."""
    fields = ["declarations", "wire", "probes", "reused",
              *(f"{reader}_{charge}" for reader in READERS for charge in CHARGES),
              "opaque_declarations", "opaque_wire"]
    record = re.fullmatch(
        r"native differential passed "
        + "".join(field + r"=([1-9][0-9]{0,7}) " for field in fields)
        + " ".join(field + r"=([a-f0-9]{64})" for field in IDENTITIES) + r"\n?", raw)
    if record is None or len(set(record.groups()[len(fields):])) != len(IDENTITIES):
        raise ValueError(f"invalid CIC wire differential verdict: {raw[:300]}")
    values = dict(zip(fields, map(int, record.groups()[:len(fields)]), strict=True))
    if (values["opaque_declarations"] <= values["declarations"]
            or values["opaque_wire"] <= values["wire"]):
        raise ValueError("missing larger CIC opaque closure")
    if values["indexed_pass"] != values["shared_pass"] or values["reused"] > values["wire"]:
        raise ValueError("inconsistent CIC shared expansion")
    for reader in READERS:
        decode, step, work, arena, stack, size, sealed = (
            values[f"{reader}_{charge}"] for charge in CHARGES)
        if (work != decode + 2 * step or size != arena + 32 * stack
                or arena < values["wire"] or not decode < sealed < decode + step):
            raise ValueError(f"inconsistent {reader} CIC resource account")
    return values


def verdict(raw: str) -> str:
    """Require a unique complete verdict after all readers and controls finish."""
    _metrics(raw)
    return raw.rstrip()


def _laws(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("expected the pinned HoldFast credit laws as a regular file")
    with path.open("rb") as handle:
        data = handle.read(65537)
    if len(data) > 65536 or receipts.digest_bytes(data) != CREDIT_LAWS:
        raise ValueError("wrong HoldFast credit laws identity")
    return data


@dataclass(frozen=True)
class Account:
    prefix: int
    parse: int
    serialize: int
    step: int
    work: int
    arena: int
    stack: int

    def validate(self, wire: int) -> None:
        if (self.work != self.prefix + 2 * self.step or self.prefix != self.parse + self.serialize
                or min(self.parse, self.serialize) <= wire or self.arena <= 2 * wire):
            raise ValueError("inconsistent independent CIC resource account")

    def summary(self, label: str) -> str:
        return (f"{label}_prefix={self.prefix} {label}_parse={self.parse} "
                f"{label}_serialize={self.serialize} {label}_pass={self.step} "
                f"{label}_work={self.work} {label}_arena={self.arena} {label}_stack={self.stack}")


@dataclass(frozen=True)
class Judgment:
    original: Account
    opaque: Account
    sealed: int

    def summary(self) -> str:
        return (f"independent=passed {self.original.summary('judgment')} "
                f"judgment_sealed={self.sealed} {self.opaque.summary('opaque')}")


def _measured(result: str, judgment: Judgment) -> str:
    values = _metrics(result)
    lines = ["From Stdlib Require Import NArith.", "Require Import Trial."]
    for reader in READERS:
        charges = " ".join(f"{values[f'{reader}_{key}']}%N" for key in ("decode", "pass", "work"))
        lines.append(f"Definition {reader} := paid_trial {charges} eq_refl eq_refl.")
    for label, account in (("independent", judgment.original), ("monotone", judgment.opaque)):
        lines.append(f"Definition {label} := paid_trial {account.prefix}%N {account.step}%N "
                     f"{account.work}%N eq_refl eq_refl.")
    return "\n".join(lines) + "\n"


def _check_credits(work: Path, environment: dict[str, str], rocq: str,
                   laws: Path, result: str, judgment: Judgment) -> str:
    """Instantiate the external laws on the measured charges in the same private build."""
    (work / "resource_credits.v").write_bytes(_laws(laws))
    (work / "Measured.v").write_text(_measured(result, judgment), encoding="ascii")
    names = [f"Measured.{reader}" for reader in (*READERS, "independent", "monotone")]
    query = proofaudit.sealed_field_query(["Measured"], names)
    (work / "Audit.v").write_text(query, encoding="ascii")
    for source in ("resource_credits.v", "Trial.v", "Measured.v"):
        _run(work, environment, rocq, "c", "-q", source)
    report = _run(work, environment, rocq, "c", "-q", "Audit.v")
    if any(proofaudit.sealed_field_assumptions(report, names).values()):
        raise ValueError("CIC credit trial has assumptions")
    _run(work, environment, str(Path(rocq).with_name("rocqchk")), "-silent", "Measured")
    return f" credit_laws={CREDIT_LAWS} measured={receipts.digest(work / 'Measured.v')}"


def _isolated(work: Path, environment: dict[str, str], rocq: str, result: str) -> None:
    """Replay the committed files in a separate kernel without the prelude."""
    _, opaque, _, original, sealed, envelope, refutation = result.rsplit(" ", len(IDENTITIES))
    child = {**environment, "FH_CIC_STAGE": "replay",
             "FH_CIC_ORIGINAL": envelope.removeprefix("envelope="),
             "FH_CIC_OPAQUE": opaque.removeprefix("opaque_envelope="),
             "FH_CIC_SEALED": refutation.removeprefix("refutation=")}
    (work / "Isolated.v").write_text(ISOLATED, encoding="ascii")
    response = _run(work, child, rocq, "c", "-q", "-noinit", "Isolated.v")
    if response.removesuffix("\n") != f"isolated prefix passed {original} {sealed} {opaque}":
        raise ValueError(f"wrong CIC isolated replay identities: {response[:300]}")


def _independent(work: Path, environment: dict[str, str], result: str) -> Judgment:
    """Run the partial judgment without linking the Rocq runtime."""
    _, opaque, controls, _, _, envelope, refutation = result.rsplit(" ", len(IDENTITIES))
    report = _run(work, environment, str(work / "bounded"), environment["FH_CIC_BUILD"],
                  controls.removeprefix("controls="), envelope.removeprefix("envelope="),
                  refutation.removeprefix("refutation="), opaque.removeprefix("opaque_envelope="))
    account = (r"prefix=([1-9][0-9]{0,7}) parse=([1-9][0-9]{0,7}) serialize=([1-9][0-9]{0,7}) "
               r"pass=([1-9][0-9]{0,7}) work=([1-9][0-9]{0,7}) arena=([1-9][0-9]{0,7}) "
               r"stack=([1-9][0-9]{0,3})")
    match = re.fullmatch("independent passed " + account
                         + r" sealed=([1-9][0-9]{0,7}) opaque " + account + r"\n?", report)
    if not match:
        raise ValueError(f"invalid independent CIC verdict: {report[:300]}")
    numbers = tuple(map(int, match.groups()))
    original = Account(*numbers[:7])
    secondary = Account(*numbers[8:])
    sealed = numbers[7]
    values = _metrics(result)
    original.validate(values["wire"])
    secondary.validate(values["opaque_wire"])
    if not original.prefix < sealed < original.prefix + original.step:
        raise ValueError("inconsistent independent CIC sealed cost")
    return Judgment(original, secondary, sealed)


def replay(root: Path, credit_laws: Path | None = None) -> str:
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
        for relative, directory in ((PROOF, work), (PLUGIN, plugin),
                                    (INDEPENDENT, work), (TRIAL, work)):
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
        compiler = switch / "bin/ocamlopt"
        _run(work, environment, str(compiler), "-warn-error", "+8", "-o", "bounded", "bounded.ml")
        material = [proofenv.ROCQ_SWITCH, *sources.values(), receipts.digest(Path(rocq)),
                    receipts.digest(compiler), receipts.digest(work / "bounded"),
                    receipts.digest(work / "ProofSupport.vo")]
        identity = receipts.digest_bytes("\n".join(material).encode("ascii"))
        environment["FH_CIC_BUILD"] = identity
        environment["FH_CIC_STAGE"] = "export"
        result = verdict(_run(work, environment, rocq, "c", "-q", "Replay.v"))
        _isolated(work, environment, rocq, result)
        independent = _independent(work, environment, result)
        credit = ("" if credit_laws is None else
                  _check_credits(work, environment, rocq, credit_laws, result, independent))
        if sources != receipts.file_digests(root, INPUTS):
            raise ValueError("CIC sources changed during replay")
        return f"{result} build={identity} isolated=passed {independent.summary()}{credit}"
