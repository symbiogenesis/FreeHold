# SPDX-License-Identifier: Apache-2.0
"""Replay the bounded history checker's raster worlds in Gallina."""

import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from tests.harness import Case, ensure
from tests.test_disclosure_history import GRANT, RIGHT, SCHEDULE, Cohort, _cohort
from tests.test_raster_export import ROOT
from vos import env, proof_staging, toolenv
from vos.cli.proofs import STRICT
from vos.disclosure_history import Grant, Observation, Slot, check_histories


def _items(values: Iterable[str]) -> str:
    return "[" + ";".join(values) + "]"


def _numbers(values: Iterable[int]) -> str:
    return _items(map(str, values))


def _grant(g: Grant) -> str:
    return (f"RasterExport.grant {g.generation} {g.serial} {g.principal} {g.request_id} "
            f"{g.session} {g.snapshot} {g.recipient} {g.destination} {g.ceiling}")


def _slot(s: Slot) -> str:
    grant = "None" if s.grant is None else f"(Some ({_grant(s.grant)}))"
    rights = _items(f"right {r.site} {r.recipient} {r.resolution} {r.first} {r.last}"
                    for r in s.rights)
    return f"slot {s.generation} {s.interval} {grant} {rights}"


def _observation(o: Observation) -> str:
    packet = "None"
    if o.packet is not None:
        grant, wire = o.packet
        packet = f"(Some ({_grant(grant)}, {_numbers(wire)}))"
    stamps = _items(f"({a},{b},{t})" for a, b, t in o.timestamps)
    return (f"observe {_numbers(o.requests)} {packet} {stamps} {_numbers(o.metadata)} "
            f"({o.duration},{o.progress},{o.faults},{o.restarts},{str(o.stopped).lower()})")


def _cases(cohort: Cohort) -> str:
    entries: list[str] = []
    for world, trace in cohort.items():
        crop = "RasterExport.crop " + " ".join(map(str, world.crop))
        arrivals = _items(_items("None" if t is None else f"Some {t}" for t in row)
                          for row in world.arrivals)
        entries.append(f"(({_numbers(world.source)}, {crop}, {arrivals}), "
                       f"{_items(map(_observation, trace))})")
    return _items(entries)


def _trial() -> str:
    lines = ["From Stdlib Require Import List.",
             "Require Import JointDisclosure.", "Import ListNotations."]
    decisions: list[str] = []

    def compare(cohort: Cohort, slots: tuple[Slot, ...] = SCHEDULE,
                life: int = 2, fresh: int = 1, *, valid: bool = False) -> None:
        name = f"data{len(decisions)}"
        lines.append(f"Definition {name} : Cases := {_cases(cohort)}.")
        run = f"accepts {_items(map(_slot, slots))} {name} {life} {fresh}"
        try:
            counts = check_histories(slots, tuple(cohort), cohort,
                                     lifetime_bits=life, interval_bits=fresh)
        except ValueError:
            if valid:
                raise
            decisions.append(f"negb ({run})")
        else:
            ensure(valid, f"Python accepted negative case {name}")
            decisions.append(run)
            pop = f"(map snd {name})"
            start = 0
            for p in counts:
                i = p.slot
                if i and slots[i].interval != slots[i-1].interval:
                    start = i
                decisions.append(f"Nat.eqb (lifetime {pop} {i+1}) {p.lifetime_transcripts}")
                decisions.append(f"Nat.eqb (interval {pop} {i+1} {start}) {p.interval_transcripts}")

    traces = _cohort()
    compare(traces, valid=True)
    compare(traces, life=1)
    compare(traces, fresh=0)
    compare(traces, (*SCHEDULE[:2], replace(SCHEDULE[2], interval=0)))
    compare(traces, (*SCHEDULE[:2], replace(SCHEDULE[2], grant=GRANT)))
    for r in (replace(RIGHT, first=11), replace(RIGHT, site=1), replace(RIGHT, resolution=0)):
        compare(traces, (SCHEDULE[0], replace(SCHEDULE[1], rights=(r,)), SCHEDULE[2]))
    world = next(iter(traces))
    before, sent, after = traces[world]
    if sent.packet is None:
        raise AssertionError("missing packet")
    _, wire = sent.packet
    for event in (replace(sent, packet=(replace(GRANT, recipient=77), wire)),
                  replace(sent, packet=(GRANT, wire[:-1] + b"x")),
                  replace(sent, packet=None), replace(sent, timestamps=()),
                  replace(sent, metadata=(1,)), replace(sent, requests=(1,)),
                  replace(sent, progress=0), replace(sent, stopped=True)):
        compare({**traces, world: (before, event, after)})
    clean = {w: tuple(replace(o, timestamps=()) for o in h) for w, h in traces.items()}
    compare(clean, tuple(replace(s, rights=()) for s in SCHEDULE), 0, 0, valid=True)
    lines.append(f"Eval vm_compute in forallb (fun b => b) {_items(decisions)}.")
    return "\n".join(lines) + "\n"


def _comparison() -> None:
    work = toolenv.environment(ROOT, sys.platform).parent
    with tempfile.TemporaryDirectory(prefix="joint-proof-", dir=work) as directory:
        temp = Path(directory)
        stage = temp / "library"
        staged = proof_staging.stage(ROOT, stage, ("JointDisclosure.v",))
        flags = ["-Q", str(stage), ""]
        for artifact in staged.sources:
            built = subprocess.run([*env.rocq_command(), "-q", *flags, *STRICT, str(artifact)],
                                   cwd=stage, capture_output=True, text=True, timeout=90, check=False)
            ensure(built.returncode == 0 and not built.stderr and not built.stdout,
                   f"strict compile of {artifact.name}: {built.stderr or built.stdout}")
        checked = subprocess.run([*env.rocqchk_command(), "-silent", *flags, "JointDisclosure"],
                                 cwd=stage, capture_output=True, text=True, timeout=180, check=False)
        ensure(checked.returncode == 0, f"kernel recheck: {checked.stderr or checked.stdout}")
        (temp / "Trial.v").write_text(_trial(), encoding="utf-8")
        done = subprocess.run([*env.rocq_command(), "-q", *flags, "Trial.v"],
                              cwd=temp, capture_output=True, text=True, timeout=90, check=False)
        ensure(done.returncode == 0 and not done.stderr, f"history trial: {done.stderr}")
        result = " ".join(done.stdout.split())
        ensure(result == "= true : bool", f"history disagreement: {result}")
        staged.validate(ROOT)


def cases() -> list[Case]:
    return [Case("joint history and prefix support agreement", _comparison, lane="toolchain")]
