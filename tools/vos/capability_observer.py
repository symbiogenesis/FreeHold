# SPDX-License-Identifier: Apache-2.0
"""[First capability comparison](../../docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)."""

from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from typing import TYPE_CHECKING, Literal

from . import differential, receipts, rtltrace, rvfi, trace

if TYPE_CHECKING:
    from .asm import Site


def adjacent_source(source: str) -> str:
    """Keep the first three checks and both exits of [cap-memory](../../corpus/cap-memory.s)."""
    markers = list(differential.CHECK_RE.finditer(source))
    numbers = [int(mark[1]) for mark in markers]
    if numbers[:4] != [1, 2, 3, 4] or numbers.count(0) != 1 or numbers[-1] != 0:
        raise ValueError("cap-memory lacks the ordered granule checks and pass boundary")
    # Phase three checks the neighbour. Read the overwritten word again while
    # both results still describe the same ordinary store.
    prefix = source[:markers[3].start()]
    prefix = "\n".join(line for line in prefix.splitlines() if not line.lstrip().startswith("#"))
    return (prefix + "\n        lc c12, 0(c10)\n        cgettag t0, c12\n"
            "        bnez t0, fail\n" + source[markers[-1].start():])


def check_path(records: list[str], sites: Sequence[Site],
               symbols: dict[str, tuple[str, int]], *, adjacent: bool) -> None:
    """Require the complete assembled success path ending at the HTIF store."""
    fail, passed, halt = (
        symbols[label][1] for label in ("fail", "pass" if adjacent else "exit", "halt"))
    path = [site for site in sites if site.address < fail or passed <= site.address < halt]
    accesses: list[tuple[str, list[str]]] = []
    for site, group in zip(path, trace.instruction_groups(records), strict=True):
        if group[0] != f"I {site.address:016X} {site.word:08X}" or any(
                line.startswith("T ") for line in group[1:]):
            raise ValueError(f"unexpected workload retirement at {site.address:#x}")
        if site.opcode in {"lc", "sc", "sd"}:
            accesses.append((site.opcode, group[1:]))
        elif any(line.startswith(("W ", "R ")) for line in group[1:]):
            raise ValueError("unexpected workload memory effect")
    if not adjacent:
        return  # The paired workload checker already compares every access.
    if len(records) < 2 or not records[1].startswith("X 8 1 "):
        raise ValueError("missing tagged store-side root")
    saved = records[1].split()[-1]
    zero = "0" * 16
    scratch, tohost = symbols["scratch"][1], symbols["tohost"][1]
    digits = rvfi.address_digits(records)

    def access(kind: str, address: int, tag: int, value: str) -> str:
        return f"{kind} {address:0{digits}X} 8 {tag} {value}"

    store = ("sc", [access("W", scratch, 1, saved)])
    clear = ("sd", [access("W", scratch, 0, zero)])
    cleared = ("lc", [access("R", scratch, 0, zero), f"X 12 0 {zero}"])
    if accesses != [
        store, ("lc", [access("R", scratch, 1, saved), f"X 11 1 {saved}"]),
        clear, cleared,
        store, ("sc", [access("W", scratch + 8, 1, saved)]), clear,
        ("lc", [access("R", scratch + 8, 1, saved), f"X 12 1 {saved}"]), cleared,
        ("sd", [access("W", tohost, 0, f"{1:016X}")]),
    ]:
        raise ValueError("adjacent-granule store, load, tag or exit mismatch")


type LoadPath = Literal["bank", "forwarded", "bitmap", "uart", "block", "dtb"]


@dataclass(frozen=True)
class Sample:
    """Read the response before filtering and the committed register independently of RVFI."""

    order: int
    pc: int
    source: LoadPath
    address: int
    memory: int  # tag above the 64 data bits
    destination: int
    delivered: int


class LoadMismatchError(ValueError):
    def __init__(self, order: int, kind: str) -> None:
        self.order = order
        self.kind = kind
        super().__init__(f"retirement {order}: {kind} mismatch")


def _loads(golden: list[str]) -> list[Sample]:
    loads: list[Sample] = []
    for order, group in enumerate(trace.instruction_groups(golden)):
        if not any(line.startswith("R ") for line in group[1:]):
            continue
        if len(group) != 3 or not group[1].startswith("R ") or not group[2].startswith("X "):
            raise ValueError(f"retirement {order} lacks the sole read and register write")
        _, address, width, rtag, bits = group[1].split()
        _, register, xtag, value = group[2].split()
        if width != "8" or int(address, 16) % 8 or len(bits) != 16 or int(register) == 0:
            raise ValueError(f"retirement {order} is not an aligned capability load")
        loads.append(Sample(order, int(group[0].split()[1], 16), "bank", int(address, 16),
                            int(rtag + bits, 16), int(register), int(xtag + value, 16)))
    if not loads:
        raise ValueError("no capability loads in the reference")
    return loads


def compare(golden: list[str], frame: bytes, samples: Sequence[Sample]) -> None:
    """Compare one qualified Sail arm with the full frame and ordered independent samples."""
    decoded = rtltrace.decode_v2(frame)
    if decoded.hart != 0:
        raise ValueError("the scalar workload requires hart zero")
    expected = _loads(golden)
    if len(samples) != len(expected):
        raise ValueError(f"expected {len(expected)} load observations, got {len(samples)}")
    actual = list(trace.instruction_groups(decoded.records))
    reference = list(trace.instruction_groups(golden))
    for want, got in zip(expected, samples, strict=True):
        order = want.order
        if (got.order != order or got.pc != want.pc or got.source not in ("bank", "forwarded")
                or order >= len(actual) or actual[order][0] != reference[order][0]):
            raise LoadMismatchError(order, "load identity")
        if (got.address, got.memory) != (want.address, want.memory):
            raise LoadMismatchError(order, "memory response")
        if (got.destination, got.delivered) != (want.destination, want.delivered):
            raise LoadMismatchError(order, "register delivery")
        if actual[order][1:2] != reference[order][1:2]:
            raise LoadMismatchError(order, "read probe")
        if actual[order][2:] != reference[order][2:]:
            raise LoadMismatchError(order, "write probe")
    result = trace.adjudicate(golden, decoded.records)
    if not result.ok or result.compared != len(golden) or result.compared != len(decoded.records):
        raise ValueError(f"incomplete or divergent frame: {result.line()}")


def controls(golden: list[str]) -> dict[str, object]:
    """Exercise the comparison with synthetic probes, including faithfully reported bad delivery."""
    frame = rtltrace.carry_normalized_v2(golden)
    samples = _loads(golden)
    compare(golden, frame, samples)
    groups = list(trace.instruction_groups(golden))
    detections: list[tuple[int, str]] = []
    for index, sample in enumerate(samples):
        order = sample.order
        for kind, effect, change in (
            ("memory response", 1, replace(sample, memory=sample.memory ^ (1 << 64))),
            ("read probe", 1, sample),
            ("register delivery", 2, replace(sample, delivered=sample.delivered ^ (1 << 64))),
            ("write probe", 2, sample),
        ):
            changed = groups[order].copy()
            fields = changed[effect].split()
            fields[-2] = "1" if fields[-2] == "0" else "0"
            changed[effect] = " ".join(fields)
            wire = rtltrace.carry_normalized_v2(
                line for i, group in enumerate(groups) for line in (changed if i == order else group))
            observed = samples.copy()
            observed[index] = change
            try:
                compare(golden, wire, observed)
            except LoadMismatchError as exc:
                if (exc.order, exc.kind) != (order, kind):
                    raise
                detections.append((order, kind))
            else:
                raise ValueError(f"undetected {kind} fault at retirement {order}")
    return {"scope": "synthetic-observer", "frame_sha256": receipts.digest_bytes(frame),
            "samples": [asdict(sample) for sample in samples], "detected": detections}
