# SPDX-License-Identifier: Apache-2.0
"""Check tag-plane density ratios (`R-15-203`) and DECTED/SECDED codeword metadata arithmetic (`R-15-181a`, `R-15-247a`) across register and spec (`K-54`)."""

import re
from dataclasses import dataclass
from itertools import pairwise
from typing import TYPE_CHECKING

from vos import figures
from vos.checks.counts_fields import GRANULE_RE, PAYLOAD_RE
from vos.register import REGISTER

if TYPE_CHECKING:
    from . import Context

SPEC = "docs/spec.md"

# Bare tag-plane density claims (`100 / granule` % and `1000 / granule` MB/GB), repaired under `--fix`.
TAG_PLANE: list[tuple[str, str, str]] = [
    (REGISTER, "mb-per-gb", r"(?<=granule is )[\d.]+(?= MB per GB of data)"),
    (REGISTER, "plane-exact", r"(?<=native tags cost )[\d.]+(?=% plus that code)"),
    (REGISTER, "plane-short", r"(?<=tag-plane density doubles to )[\d.]+(?=% of the array)"),
    (SPEC, "mb-per-gb", r"(?<=granule is )[\d.]+(?= MB per GB of data)"),
    (SPEC, "plane-exact", r"(?<=native tags cost )[\d.]+(?=% plus that code)"),
    (SPEC, "plane-short", r"(?<=the tag plane doubles to )[\d.]+(?=% of the array)"),
    (REGISTER, "plane-short", r"(?<=tag plane's ~)[\d.]+(?=% share of the array)"),
    (SPEC, "plane-short", r"(?<=tag plane's ~)[\d.]+(?=% share of the array)"),
]

# Minimum Hamming distance for double-error correction + triple-error detection (d >= 2 + 3 + 1 = 6).
DISTANCE = 6

# Minimum check bits for a distance-6 binary code over `k` tag bits (verified in
# [test_dected_floor.py](../../tests/test_dected_floor.py)): `DECTED_FLOOR_ANY` allows
# nonlinear codes (Nordstrom-Robinson at k=8); `DECTED_FLOOR_LINEAR` restricts to linear codes.
DECTED_FLOOR_ANY: dict[int, int] = {
    1: 5,   # [6,1,6] repetition code
    2: 7,   # [9,2,6]; Plotkin bound A(8,6) <= 2 < 4
    4: 8,   # [12,4,6]; Plotkin bound A(11,6) <= 12 < 16
    8: 8,   # Nordstrom-Robinson (16,256,6); A(15,6) = A(14,5) <= 154 < 256
}
DECTED_FLOOR_LINEAR: dict[int, int] = {
    **DECTED_FLOOR_ANY,
    8: 9,   # [17,8,6]; residual code [10,7,3] at d=6 violates Hamming bound (2^7 * 11 > 2^10)
}

# Normative and fallback codeword patterns in `R-15-181a`.
SECDED_RE = re.compile(r"data payload is \d+ bits with (\d+) SECDED check bits")
SHARE_RE = re.compile(r"DECTED code of (?:about )?(\d+) (?:check )?bits.*?tag plane with its "
                      r"own code is (\d+), some ([\d.]+)% of the payload")
FEWEST_RE = re.compile(r"the fewest any code of minimum distance (\d+) over (\d+) "
                       r"(?:tag )?bits admits")
TOTAL_RE = re.compile(r"total metadata of some (\d+) bits per (\d+) data bits \(([\d.]+)%\)")
FALLBACK_RE = re.compile(r"(\d+) bits \((\d+) per \1, ([\d.]+)%, the tag plane with its code "
                         r"(\d+) of them at ([\d.]+)%\) is the fallback")

# Codeword-width ladder patterns in `R-15-181a` and `docs/spec.md`.
_SERIES = r"\d+(?:, (?:and )?\d+)+"
LIST_RE = re.compile(rf"\(({_SERIES}) check bits at ({_SERIES}) tag bits, the fewest a "
                     r"linear code of minimum distance (\d+) admits")
LADDER_RE = re.compile(r"full ladder is ([\d.]+(?: / [\d.]+)+)% where the data code alone "
                       r"reads ([\d.]+(?: / [\d.]+)+)%")
DECLINED_RE = re.compile(r"(\d+) is declined as the smallest ladder step")
SPEC_DATA_RE = re.compile(rf"SECDED alone falls ([\d.]+(?: → [\d.]+)+)% across payloads of "
                          rf"({_SERIES}) data bits")
SPEC_TOTAL_RE = re.compile(r"total metadata per byte of data falls "
                           r"\*\*([\d.]+(?: → [\d.]+)+)%\*\*")
SPEC_STEP_RE = re.compile(r"the step from (\d+) to (\d+) is worth (\d+(?:\.\d+)?) points where "
                          r"the data code alone showed (\d+(?:\.\d+)?)")
SPEC_LAST_RE = re.compile(r"(\d+) is not taken, its further ([\d.]+) points being the "
                          r"smallest step on the ladder")
SPEC_PLANE_RE = re.compile(r"tag plane with its own code is (\d+) of the (\d+) at (\d+) and "
                           r"(\d+) of the (\d+) at (\d+)")

# DECTED-inclusive MB/GB and sidecar bands in `R-15-247a` and `docs/spec.md`.
BAND_MB_RE = re.compile(r"about (\d+)–(\d+) MB of SRAM per GB")
BAND_PCT_RE = re.compile(r"some ([\d.]+)–([\d.]+)% of the bulk array")
SIDECAR_RE = re.compile(r"consume (\d+)–(\d+)% of a ([\d.]+)–([\d.]+) GB first class")
TIER_RE = re.compile(r"a (\d+) GB bulk tier")


@dataclass(frozen=True)
class CodewordLayout:
    """One codeword width R-15-181a prices: its payload, the tag bits it carries, and
    the bits the entry gives the plane with its code and the metadata in total."""

    payload_bits: int
    tag_bits: int
    tag_plane_bits: int
    metadata_bits: int | None


@dataclass(frozen=True)
class MetadataOverhead:
    """One payload on the ladder, its metadata as exact percentages of the payload: all
    of it at the linear floor, and the data code alone."""

    payload_bits: int
    metadata_pct: float
    secded_pct: float


def secded_bits(k: int) -> int:
    """Extended Hamming's check bits over `k` data bits: the smallest r with
    2^r >= k + r + 1, plus the overall parity bit."""
    r = 1
    while 2 ** r < k + r + 1:
        r += 1
    return r + 1


def _pct(bits: int, payload: int) -> str:
    return figures.quantize(100 * bits / payload, 1)


def _whole(v: float) -> int:
    """A derived figure stated as a whole number, rounded the way `quantize` rounds."""
    return int(figures.quantize(v, 0).replace(",", ""))


def _series(text: str) -> list[int]:
    return [int(v) for v in re.findall(r"\d+", text)]


def _only(pattern: re.Pattern[str], raw: str, what: str,
          missed: list[str]) -> re.Match[str] | None:
    """The one sentence of the specification a pattern reads, or a finding: a sentence
    reworded away and a sentence stated twice are both readings this rule cannot make."""
    hits = list(pattern.finditer(raw))
    if len(hits) != 1:
        missed.append(f"{SPEC} states {what} in {len(hits)} places this rule reads, "
                      "where it reads exactly one")
        return None
    return hits[0]


def _floor(tag_bits: int, what: str, granule_bits: int, missed: list[str]) -> int | None:
    floor = DECTED_FLOOR_ANY.get(tag_bits)
    if floor is None:
        missed.append(f"{what} carries {tag_bits} tag bits at the {granule_bits}-bit granule, a count the "
                      f"distance-{DISTANCE} floor table does not cover; table it with the "
                      "code reaching it and the bound behind it")
    return floor


def _normative(body: str, granule_bits: int, payload_bits: int, missed: list[str]) -> CodewordLayout | None:
    """The normative codeword: a code at or above its floor, and totals that are sums."""
    tag_bits = payload_bits // granule_bits
    floor = _floor(tag_bits, f"R-15-181a's {payload_bits}-bit payload", granule_bits, missed)
    plane_share = SHARE_RE.search(body)
    if not plane_share:
        missed.append("R-15-181a no longer states the tag plane's share of the codeword "
                      "in a form this rule reads")
        return None
    dected_check_bits = int(plane_share.group(1))
    tag_plane_bits = int(plane_share.group(2))
    plane_pct = plane_share.group(3)
    if floor is not None and dected_check_bits < floor:
        missed.append(f"R-15-181a puts a DECTED code of {dected_check_bits} check bits over {tag_bits} tag "
                      f"bits, below the {floor} any code of minimum distance {DISTANCE} "
                      f"over {tag_bits} bits needs")
    fewest = FEWEST_RE.search(body)
    if not fewest and re.search(r"\bfewest\b", body):
        missed.append("R-15-181a calls its DECTED width the fewest in a form this rule does "
                      "not read")
    if fewest and floor is not None and (int(fewest.group(1)), int(fewest.group(2)),
                                         dected_check_bits) != (DISTANCE, tag_bits, floor):
        missed.append(f"R-15-181a calls its {dected_check_bits} check bits the fewest any code of "
                      f"minimum distance {fewest.group(1)} over {fewest.group(2)} bits "
                      f"admits, where {tag_bits} tag bits at distance {DISTANCE} need {floor}")
    if tag_plane_bits != tag_bits + dected_check_bits:
        missed.append(f"R-15-181a puts the tag plane with its code at {tag_plane_bits} bits, where "
                      f"its {tag_bits} tag bits under {dected_check_bits} check bits give {tag_bits + dected_check_bits}")
    if plane_pct != _pct(tag_plane_bits, payload_bits):
        missed.append(f"R-15-181a states the tag plane's share as {plane_pct}% of the payload, "
                      f"where {tag_plane_bits} bits per {payload_bits} give {_pct(tag_plane_bits, payload_bits)}%")

    secded, total = SECDED_RE.search(body), TOTAL_RE.search(body)
    if not (secded and total):
        missed.append("R-15-181a no longer states its SECDED check bits and total metadata "
                      "in a form this rule reads")
        return CodewordLayout(payload_bits, tag_bits, tag_plane_bits, None)
    secded_check_bits = int(secded.group(1))
    metadata_bits = int(total.group(1))
    stated_payload_bits = int(total.group(2))
    metadata_pct = total.group(3)
    if secded_check_bits != secded_bits(payload_bits):
        missed.append(f"R-15-181a puts {secded_check_bits} SECDED check bits over its {payload_bits}-bit payload, "
                      f"where extended Hamming needs {secded_bits(payload_bits)}")
    if stated_payload_bits != payload_bits:
        missed.append(f"R-15-181a states its total metadata per {stated_payload_bits} data bits, where its "
                      f"payload is {payload_bits}")
    expected_metadata_bits = secded_check_bits + tag_bits + dected_check_bits
    if metadata_bits != expected_metadata_bits:
        missed.append(f"R-15-181a puts the codeword's metadata at {metadata_bits} bits, where {secded_check_bits} "
                      f"SECDED, {tag_bits} tag and {dected_check_bits} DECTED bits give {expected_metadata_bits}")
    if metadata_pct != _pct(metadata_bits, payload_bits):
        missed.append(f"R-15-181a states its total metadata as {metadata_pct}%, where {metadata_bits} bits "
                      f"per {payload_bits} give {_pct(metadata_bits, payload_bits)}%")
    return CodewordLayout(payload_bits, tag_bits, tag_plane_bits, metadata_bits)


def _fallback(body: str, granule_bits: int, missed: list[str]) -> CodewordLayout | None:
    """The fallback codeword, whose code's width is implied rather than stated: the
    plane with its code less the tag bits under it, held at the same floor."""
    m = FALLBACK_RE.search(body)
    if not m:
        missed.append("R-15-181a no longer states its fallback codeword in a form this "
                      "rule reads")
        return None
    payload_bits, metadata_bits, metadata_pct = int(m.group(1)), int(m.group(2)), m.group(3)
    tag_plane_bits, plane_share = int(m.group(4)), m.group(5)
    tag_bits = payload_bits // granule_bits
    floor = _floor(tag_bits, f"R-15-181a's {payload_bits}-bit fallback", granule_bits, missed)
    if floor is not None and tag_plane_bits - tag_bits < floor:
        missed.append(f"R-15-181a's {payload_bits}-bit fallback gives the tag plane with its code "
                      f"{tag_plane_bits} bits, leaving {tag_plane_bits - tag_bits} check bits over {tag_bits} tag "
                      f"bits, below the {floor} any code of minimum distance {DISTANCE} "
                      f"over {tag_bits} bits needs")
    expected_metadata_bits = secded_bits(payload_bits) + tag_plane_bits
    if metadata_bits != expected_metadata_bits:
        missed.append(f"R-15-181a puts the {payload_bits}-bit fallback's metadata at {metadata_bits} bits, "
                      f"where {secded_bits(payload_bits)} SECDED check bits and the plane's {tag_plane_bits} "
                      f"give {expected_metadata_bits}")
    if metadata_pct != _pct(metadata_bits, payload_bits):
        missed.append(f"R-15-181a states the fallback's total metadata as {metadata_pct}%, where "
                      f"{metadata_bits} bits per {payload_bits} give {_pct(metadata_bits, payload_bits)}%")
    if plane_share != _pct(tag_plane_bits, payload_bits):
        missed.append(f"R-15-181a states the fallback plane's share as {plane_share}%, where "
                      f"{tag_plane_bits} bits per {payload_bits} give {_pct(tag_plane_bits, payload_bits)}%")
    return CodewordLayout(payload_bits, tag_bits, tag_plane_bits, metadata_bits)


def _check_bits(m: re.Match[str] | None, where: str, missed: list[str]) -> list[int] | None:
    """A per-rung list of the DECTED code's check bits, against the linear floor at each
    tag count it names; the tag counts are what the ladder beside it is priced at."""
    if not m:
        missed.append(f"{where} no longer states the DECTED code's check bits per tag count "
                      "in a form this rule reads")
        return None
    bits, tags, distance = _series(m.group(1)), _series(m.group(2)), int(m.group(3))
    if len(bits) != len(tags):
        missed.append(f"{where} lists {len(bits)} check-bit counts against {len(tags)} tag "
                      "counts")
        return None
    if distance != DISTANCE:
        missed.append(f"{where} prices the tag code at minimum distance {distance}, where "
                      f"double-error correction with triple-error detection needs {DISTANCE}")
    for t, b in zip(tags, bits, strict=True):
        want = DECTED_FLOOR_LINEAR.get(t)
        if want is None:
            missed.append(f"{where} names {t} tag bits, a count the distance-{DISTANCE} "
                          "floor table does not cover")
        elif b != want:
            missed.append(f"{where} states {b} check bits at {t} tag bits, where the fewest "
                          f"a linear code of minimum distance {DISTANCE} admits is {want}")
    return tags


def _rungs(widths: list[int], granule_bits: int, where: str, missed: list[str]) -> list[MetadataOverhead] | None:
    """The ladder at the payloads a site names: extended-Hamming SECDED over the data,
    one tag bit per granule, and the linear floor over the tags."""
    rungs = []
    for payload_bits in widths:
        tag_bits = payload_bits // granule_bits
        tag_checks = DECTED_FLOOR_LINEAR.get(tag_bits)
        if payload_bits % granule_bits or tag_checks is None:
            missed.append(f"{where} prices a {payload_bits}-bit payload, whose tag count at the {granule_bits}-bit "
                          f"granule the distance-{DISTANCE} floor table does not cover")
            return None
        data_checks = secded_bits(payload_bits)
        metadata_bits = data_checks + tag_bits + tag_checks
        rungs.append(MetadataOverhead(payload_bits, 100 * metadata_bits / payload_bits,
                                      100 * data_checks / payload_bits))
    return rungs


def _hold_series(where: str, what: str, stated: list[str], exact: list[float],
                 missed: list[str]) -> None:
    want = [figures.quantize(v, 1) for v in exact]
    if len(stated) != len(want) or not all(
            figures.same_figure(a, b) for a, b in zip(stated, want, strict=True)):
        missed.append(f"{where} states {what} as {' / '.join(stated)}%, where the rungs "
                      f"give {' / '.join(want)}%")


def _smallest_step(rungs: list[MetadataOverhead], width: int, where: str,
                   missed: list[str]) -> float | None:
    """The step onto `width`, which the site declines as the ladder's smallest."""
    widths = [rung.payload_bits for rung in rungs]
    if width not in widths[1:]:
        missed.append(f"{where} declines a {width}-bit rung its ladder does not step onto")
        return None
    steps = [lower.metadata_pct - upper.metadata_pct for lower, upper in pairwise(rungs)]
    step = steps[widths.index(width) - 1]
    if step > min(steps):
        missed.append(f"{where} declines {width} as the smallest step, where its "
                      f"{figures.quantize(step, 1)} points exceed the ladder's smallest, "
                      f"{figures.quantize(min(steps), 1)}")
    return step


def _register_ladder(accept: str, granule_bits: int, missed: list[str]) -> None:
    listed = _check_bits(LIST_RE.search(accept), "R-15-181a", missed)
    ladder = LADDER_RE.search(accept)
    if not ladder:
        missed.append("R-15-181a no longer states the metadata ladder in a form this rule "
                      "reads")
    if listed is None or not ladder:
        return
    rungs = _rungs([tag_bits * granule_bits for tag_bits in listed], granule_bits, "R-15-181a", missed)
    if rungs is None:
        return
    _hold_series("R-15-181a", "the full ladder", ladder.group(1).split(" / "),
                 [rung.metadata_pct for rung in rungs], missed)
    _hold_series("R-15-181a", "the data code's ladder", ladder.group(2).split(" / "),
                 [rung.secded_pct for rung in rungs], missed)
    declined = DECLINED_RE.search(accept)
    if not declined:
        missed.append("R-15-181a no longer names the rung it declines in a form this rule "
                      "reads")
    else:
        _smallest_step(rungs, int(declined.group(1)), "R-15-181a", missed)


def _spec_ladder(raw: str, granule_bits: int, missed: list[str]) -> None:
    listed_m = _only(LIST_RE, raw, "the DECTED code's check bits per tag count", missed)
    listed = _check_bits(listed_m, SPEC, missed) if listed_m else None
    data = _only(SPEC_DATA_RE, raw, "the data code's ladder", missed)
    total = _only(SPEC_TOTAL_RE, raw, "the full ladder", missed)
    step = _only(SPEC_STEP_RE, raw, "the step the width buys", missed)
    last = _only(SPEC_LAST_RE, raw, "the rung it declines", missed)
    if data is None:
        return
    widths = _series(data.group(2))
    if listed is not None and [tag_bits * granule_bits for tag_bits in listed] != widths:
        missed.append(f"{SPEC} names tag counts {listed} beside payloads {widths}, where the "
                      f"{granule_bits}-bit granule gives {[payload_bits // granule_bits for payload_bits in widths]}")
    rungs = _rungs(widths, granule_bits, SPEC, missed)
    if rungs is None:
        return
    _hold_series(SPEC, "the data code's ladder", data.group(1).split(" → "),
                 [rung.secded_pct for rung in rungs], missed)
    if total:
        _hold_series(SPEC, "the full ladder", total.group(1).split(" → "),
                     [rung.metadata_pct for rung in rungs], missed)
    rungs_by_width = {rung.payload_bits: rung for rung in rungs}
    if step:
        lower, upper = rungs_by_width.get(int(step.group(1))), rungs_by_width.get(int(step.group(2)))
        if lower is None or upper is None:
            missed.append(f"{SPEC} prices a step from {step.group(1)} to {step.group(2)} "
                          "its ladder does not carry")
        else:
            for name, found, want in (
                    ("the full ladder's", step.group(3), lower.metadata_pct - upper.metadata_pct),
                    ("the data code's", step.group(4), lower.secded_pct - upper.secded_pct)):
                if not figures.same_figure(found, figures.quantize(want, 1)):
                    missed.append(f"{SPEC} puts {name} step from {lower.payload_bits} to {upper.payload_bits} "
                                  f"at {found} points, where the rungs give "
                                  f"{figures.quantize(want, 1)}")
    if last:
        declined = _smallest_step(rungs, int(last.group(1)), SPEC, missed)
        if declined is not None and not figures.same_figure(
                last.group(2), figures.quantize(declined, 1)):
            missed.append(f"{SPEC} puts the step onto {last.group(1)} at {last.group(2)} "
                          f"points, where the rungs give {figures.quantize(declined, 1)}")


def _spec_plane(raw: str, normative: CodewordLayout | None, fallback: CodewordLayout | None,
                missed: list[str]) -> None:
    """The specification's restatement of R-15-181a's plane among its metadata. A
    codeword the entry could not be read for is already a finding, so a width is blamed
    on the entry only when both codewords were read and neither is it."""
    m = _only(SPEC_PLANE_RE, raw, "the tag plane's bits among the codeword's metadata",
              missed)
    if not m:
        return
    layouts_by_width = {layout.payload_bits: layout for layout in (normative, fallback)
                        if layout is not None}
    for plane, total, width in (m.group(1, 2, 3), m.group(4, 5, 6)):
        layout = layouts_by_width.get(int(width))
        if layout is None and (normative is None or fallback is None):
            continue
        if layout is None:
            missed.append(f"{SPEC} prices the tag plane at a {width}-bit codeword R-15-181a "
                          "does not state")
        elif (int(plane) != layout.tag_plane_bits
              or (layout.metadata_bits is not None and int(total) != layout.metadata_bits)):
            missed.append(f"{SPEC} gives the tag plane with its code {plane} of the {total} "
                          f"metadata bits at {width}, where R-15-181a gives {layout.tag_plane_bits} of "
                          f"{layout.metadata_bits}")


def _bands(text: str, where: str, granule_bits: int, normative: CodewordLayout | None,
           fallback: CodewordLayout | None, missed: list[str]) -> tuple[str, ...] | None:
    """R-15-247a's DECTED-inclusive bands, wherever a copy of them is stated, and the
    figures read, so that a copy can be held against the entry as well."""
    band_mb, band_pct = BAND_MB_RE.search(text), BAND_PCT_RE.search(text)
    sidecar, tier = SIDECAR_RE.search(text), TIER_RE.search(text)
    if not (band_mb and band_pct and sidecar and tier):
        missed.append(f"{where} no longer states the DECTED-inclusive bands in a form this "
                      "rule reads")
        return None
    lo_mb, hi_mb = int(band_mb.group(1)), int(band_mb.group(2))
    if lo_mb <= 1000 / granule_bits:
        missed.append(f"{where}'s DECTED band opens at {lo_mb} MB per GB, at or below the "
                      f"bare plane's {figures.quantize(1000 / granule_bits, 1)}")
    if float(band_pct.group(1)) <= 100 / granule_bits:
        missed.append(f"{where}'s DECTED band opens at {band_pct.group(1)}% of the array, "
                      f"at or below the bare plane's {figures.quantize(100 / granule_bits, 4)}")
    # the bare plane's megabytes per gigabyte, scaled by the plane with its code over
    # the tag bits alone, at the normative codeword and at the fallback
    for end, stated, layout in (("opens", lo_mb, normative), ("closes", hi_mb, fallback)):
        if layout is None:
            continue
        want = _whole(1000 / granule_bits * layout.tag_plane_bits / layout.tag_bits)
        if stated != want:
            missed.append(f"{where}'s DECTED band {end} at {stated} MB per GB, where "
                          f"R-15-181a's {layout.tag_plane_bits} bits over {layout.tag_bits} tag bits at "
                          f"{layout.payload_bits} give {want}")
    # each end's megabytes per gigabyte over the whole tier: the low end against the
    # largest first class and the high end against the smallest
    tier_gb = int(tier.group(1))
    for end, stated, mb_per_gb, first_class_gb in (
            ("low", int(sidecar.group(1)), lo_mb, sidecar.group(4)),
            ("high", int(sidecar.group(2)), hi_mb, sidecar.group(3))):
        want = _whole(mb_per_gb * tier_gb / (float(first_class_gb) * 1000) * 100)
        if stated != want:
            missed.append(f"{where} says a sidecar consumes {stated}% of a {first_class_gb} GB first "
                          f"class at the band's {end} end, where {mb_per_gb} MB per GB over a "
                          f"{tier_gb} GB tier give {want}%")
    return tuple(str(v) for v in (*band_mb.group(1, 2), *sidecar.group(1, 2, 3, 4),
                                  tier.group(1)))


def _band_text(held: tuple[str, ...]) -> str:
    mb_lo, mb_hi, s_lo, s_hi, c_lo, c_hi, gb = held
    return (f"{mb_lo}–{mb_hi} MB per GB and a {gb} GB tier's {s_lo}–{s_hi}% of a "
            f"{c_lo}–{c_hi} GB first class")


def tag_plane(ctx: Context) -> None:
    """K-54: bare tag-plane density claims (`TAG_PLANE`) and DECTED/SECDED codeword metadata arithmetic agree with `R-15-203` and `R-15-181a`.

    Rewrites bare `TAG_PLANE` ratio sites under `--fix`; checks (report-only) the
    normative and fallback codewords, check-bit floors (`DECTED_FLOOR_ANY` and
    `DECTED_FLOOR_LINEAR`), codeword-width ladders, and `R-15-247a` MB/GB and sidecar
    bands across [requirements-register.md](../../../docs/requirements-register.md) and
    [spec.md](../../../docs/spec.md).
    """
    reporter, requirements = ctx.reporter, ctx.requirements

    granule = GRANULE_RE.search(requirements.body.get("R-15-203", ""))
    payload = PAYLOAD_RE.search(requirements.body.get("R-15-181a", ""))
    if not granule or not payload:
        reporter.report("K-54", "tag-plane field(s) the register no longer fixes:", [
            None if granule else
            "R-15-203 no longer states the granule width in a form this rule reads",
            None if payload else
            "R-15-181a no longer states the codeword's data payload in a form this "
            "rule reads",
        ])
        ctx.shared["tag_plane"] = 0
        return

    granule_bits, payload_bits = int(granule.group(1)), int(payload.group(1))
    expected = {
        "plane-exact": figures.quantize(100 / granule_bits, 4),
        "plane-short": figures.quantize(100 / granule_bits, 2),
        "mb-per-gb": figures.quantize(1000 / granule_bits, 1),
    }

    missed: list[str] = []
    for file, key, pattern in TAG_PLANE:
        claim = figures.resolve_claim(ctx, file, pattern, expected[key],
                                      f"the tag plane's {key} figure")
        if bool(claim.fixed):
            reporter.line(claim.fixed)
        if bool(claim.finding):
            missed.append(claim.finding)

    body = requirements.body.get("R-15-181a", "")
    normative = _normative(body, granule_bits, payload_bits, missed)
    fallback = _fallback(body, granule_bits, missed)
    _register_ladder(requirements.accept_text.get("R-15-181a", ""), granule_bits, missed)

    registered_band = _bands(requirements.accept_text.get("R-15-247a", ""), "R-15-247a", granule_bits, normative,
                             fallback, missed)
    if SPEC in ctx.corpus:
        raw = ctx.text(SPEC)
        _spec_ladder(raw, granule_bits, missed)
        _spec_plane(raw, normative, fallback, missed)
        m = _only(BAND_MB_RE, raw, "the DECTED-inclusive megabyte band", missed)
        if m:
            start, end = raw.rfind("\n", 0, m.start()) + 1, raw.find("\n", m.end())
            spec_band = _bands(raw[start:end if end >= 0 else len(raw)], SPEC, granule_bits, normative,
                               fallback, missed)
            if bool(registered_band) and bool(spec_band) and spec_band != registered_band:
                missed.append(f"{SPEC} restates R-15-247a's bands as {_band_text(spec_band)}, "
                              f"where the entry states {_band_text(registered_band)}")

    ctx.shared["tag_plane"] = len(TAG_PLANE)
    reporter.report("K-54", "tag-plane figure(s) disagreeing with the fields they derive from:",
                    missed,
                    f"all {len(TAG_PLANE)} tag-plane figures follow the {granule_bits}-bit granule "
                    f"R-15-203 fixes and the {payload_bits}-bit payload R-15-181a fixes, and the DECTED "
                    f"code over the plane clears the distance-{DISTANCE} floor beneath every "
                    "figure built on it")
