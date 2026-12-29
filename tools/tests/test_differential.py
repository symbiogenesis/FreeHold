# SPDX-License-Identifier: Apache-2.0
"""The corpus manifest: its parse, its rewrite fixpoint, and the check count.

The manifest is versioned evidence, so its rewrite path is held to the repair
discipline: only the measured fields move, a refresh that measured what is
already recorded writes nothing at all, and a second application of any rewrite
is a byte-identical no-op. Every mutating case runs on a temp copy of the real
manifest, never the tracked one.
"""

import json
import os
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from tests.harness import Case, ensure
from vos import asm, capability_traffic, differential
from vos.corpus import find_root

# A sentinel mtime far from now: a skipped write leaves it standing, and a real
# write moves it however coarse the filesystem clock is.
_SENTINEL_NS = 1_000_000_000


@contextmanager
def _corpus_copy() -> Generator[tuple[Path, differential.Corpus]]:
    """The real manifest, copied byte-for-byte under a throwaway root."""
    manifest = find_root() / differential.CORPUS_DIR / differential.MANIFEST
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        root = Path(td)
        (root / differential.CORPUS_DIR).mkdir()
        copy = root / differential.CORPUS_DIR / differential.MANIFEST
        copy.write_bytes(manifest.read_bytes())
        yield root, differential.load(root)


def _stamp(path: Path) -> int:
    os.utime(path, ns=(_SENTINEL_NS, _SENTINEL_NS))
    return path.stat().st_mtime_ns


def _load_round_trip() -> None:
    with _corpus_copy() as (root, corpus):
        raw = json.loads((root / differential.CORPUS_DIR / differential.MANIFEST)
                         .read_text(encoding="utf-8"))
        ensure(corpus.version == raw["version"], "the corpus version must round-trip")
        ensure(corpus.trace_schema == raw["trace_schema"],
               "the trace schema must round-trip")
        ensure(len(corpus.members) == len(raw["members"]),
               f"load kept {len(corpus.members)} of {len(raw['members'])} members")
        for member, row in zip(corpus.members, raw["members"], strict=True):
            ensure((member.name, member.source, member.checks, member.records,
                    member.digest)
                   == (row["name"], row["source"], row.get("checks", 0),
                       row.get("records", 0), row.get("digest", "")),
                   f"member {row['name']} did not round-trip: {member}")
        first = corpus.members[0]
        ensure(corpus.source(first)
               == root / differential.CORPUS_DIR / first.source,
               "source() must compose the member's path under the corpus directory")


def _member_defaults() -> None:
    # A row declaring only name and source is a member nothing has measured yet.
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        root = Path(td)
        (root / differential.CORPUS_DIR).mkdir()
        (root / differential.CORPUS_DIR / differential.MANIFEST).write_text(
            '{"version": 1, "trace_schema": 1,\n'
            ' "members": [{"name": "a", "source": "a.s"}]}\n', encoding="utf-8")
        member = differential.load(root).members[0]
        ensure((member.checks, member.records, member.digest) == (0, 0, ""),
               f"an unmeasured member must default to (0, 0, ''), got {member}")


def _rewrite_fixpoint() -> None:
    # A refresh that measured exactly what the manifest records writes nothing:
    # neither the bytes nor the mtime may move.
    with _corpus_copy() as (root, corpus):
        path = root / differential.CORPUS_DIR / differential.MANIFEST
        before = path.read_bytes()
        stamp = _stamp(path)
        measured = {m.name: (m.checks, m.records, m.digest) for m in corpus.members}
        differential.rewrite(corpus, measured)
        ensure(path.read_bytes() == before,
               "a rewrite of already-recorded measurements changed the bytes")
        ensure(path.stat().st_mtime_ns == stamp,
               "a rewrite of already-recorded measurements rewrote the file anyway")


def _rewrite_updates_then_settles() -> None:
    with _corpus_copy() as (root, corpus):
        path = root / differential.CORPUS_DIR / differential.MANIFEST
        first = corpus.members[0]
        measured = {first.name: (first.checks + 1, first.records + 7,
                                 "0123456789abcdef")}
        differential.rewrite(corpus, measured)

        after = differential.load(root)
        ensure((after.members[0].checks, after.members[0].records,
                after.members[0].digest) == measured[first.name],
               f"the measured fields must land: {after.members[0]}")
        ensure(after.members[1:] == corpus.members[1:],
               "a rewrite may touch no member it was not handed a measurement for")
        ensure((after.version, after.trace_schema)
               == (corpus.version, corpus.trace_schema),
               "the declared fields are not the rewrite's to move")

        # The second application is the fixpoint: byte-identical, mtime untouched.
        settled = path.read_bytes()
        stamp = _stamp(path)
        differential.rewrite(after, measured)
        ensure(path.read_bytes() == settled and path.stat().st_mtime_ns == stamp,
               "the second application of one rewrite must be a byte-level no-op")


def _rewrite_drops_unknown_name() -> None:
    # Pins current behavior: a measured name absent from the manifest is silently
    # ignored, so a member renamed between assemble and rewrite drops its
    # measurement without a word. The audit flags this as a gap; making it a
    # finding is a decision for `rewrite`'s caller, and this case is rerecorded
    # the day that decision lands.
    with _corpus_copy() as (root, corpus):
        path = root / differential.CORPUS_DIR / differential.MANIFEST
        before = path.read_bytes()
        differential.rewrite(corpus, {"renamed-member": (9, 9, "beef")})
        ensure(path.read_bytes() == before,
               "an unknown measured name must currently change nothing")


def _count_checks() -> None:
    # `li gp, N` is the convention: gp by that name, at any indentation, and the
    # highest N is the count. `x3` is the same register but not the convention,
    # and zero is the pass marker rather than a check.
    source = ("start:\n"
              "    li gp, 3\n"
              "li gp,12\n"
              "    li x3, 5\n"
              "    li t0, 99\n"
              "    li gp, 7\n")
    ensure(differential.count_checks(source) == 12,
           f"the highest gp check must win, got {differential.count_checks(source)}")
    ensure(differential.count_checks("    li x3, 5\n") == 0,
           "li x3 is not the convention's spelling and must not count")
    ensure(differential.count_checks("    li gp, 0\n") == 0,
           "zero is the pass marker, not a check")
    ensure(differential.count_checks("") == 0, "no checks is zero")


def _traffic_fixture() -> tuple[list[str], list[asm.Site]]:
    source = (".text\n_start:\nli gp, 1\nsc c8, 0(c10)\nlc c11, 0(c10)\n"
              "li gp, 8\nlc c17, 0(c16)\ncbo.zero (c10)\n")
    assembled = asm.Assembler(source, "traffic.s")
    assembled.assemble(record_sites=True)
    bits = "C800000080008040"
    effects = [
        ["X 3 0 0000000000000001"],
        [f"W 0000000080008040 8 1 {bits}"],
        [f"R 0000000080008040 8 1 {bits}", f"X 11 1 {bits}"],
        ["X 3 0 0000000000000008"],
        [f"R 0000000080008040 8 1 {bits}", f"X 17 0 {bits}"],
        [f"W 0000000080008040 64 0 {'0' * 128}"],
    ]
    records = [record for site, group in zip(assembled.sites, effects, strict=True)
               for record in [f"I {site.address:016X} {site.word:08X}", *group]]
    return records, assembled.sites


def _capability_traffic() -> None:
    records, sites = _traffic_fixture()
    observed = capability_traffic.observe("cap-memory", records, sites)
    ensure(observed == capability_traffic.Traffic(1, 1, 0, 1, 0, "load-permission", 0x80008040),
           f"one tagged load and one filtered load should share a stored value, got {observed}")


def _capability_traffic_controls() -> None:
    records, sites = _traffic_fixture()
    access = next(record for record in records if record.startswith("R "))
    live = next(record for record in records if record.startswith("X 11 "))
    filtered = next(record for record in records if record.startswith("X 17 "))
    filtered_at = records.index(filtered)
    controls = {
        "missing destination": [record for record in records if record != live],
        "wrong destination": [record.replace("X 11 1", "X 12 1") for record in records],
        "wrong width": [record.replace(access, access.replace(" 8 1 ", " 4 1 "))
                        for record in records],
        "wrong slot": [record.replace(access, access.replace("8040", "8048", 1))
                       for record in records],
        "wrong read tag": [record.replace(access, access.replace(" 8 1 ", " 8 0 "))
                           for record in records],
        "wrong result tag": [record.replace("X 17 0", "X 17 1") for record in records],
        "wrong result encoding": [record.replace(filtered, f"{filtered[:-1]}1") for record in records],
        "trap-only": [records[0], "T 0 2"],
        "truncated": records[:filtered_at],
        "missing prefix": records[2:],
    }
    for label, changed in controls.items():
        try:
            capability_traffic.observe("cap-memory", changed, sites)
        except ValueError:
            continue
        raise AssertionError(f"capability traffic accepted {label}")


def _matched_capability_workloads() -> None:
    encoding = "C800000080008010"
    layouts = []
    for filtered in (False, True):
        workload = capability_traffic.Workload(3, filtered)
        program = asm.Assembler(workload.source(), "workload.s")
        _, symbols, _ = program.assemble(record_sites=True)
        first, end, scratch, bound, exit_pc, tohost = (
            symbols[label][1] for label in
            ("body_start", "body_end", "scratch", "bound_scratch", "report_exit", "tohost"))
        layouts.append((first, end, scratch))
        groups = []
        for site in program.sites:
            retired = f"I {site.address:016X} {site.word:08X}"
            if site.address == bound:
                groups.append([retired, f"X 10 1 {encoding}"])
            elif site.address == exit_pc:
                groups.append([retired, f"W {tohost:016X} 8 0 0000000000000001"])
            elif first <= site.address < end:
                step = (site.address - first) // 4
                address = scratch + (0, 8, 0)[step // 2]
                if step % 2:
                    groups.append([retired, f"R {address:016X} 8 1 {encoding}",
                                   f"X 13 {int(not filtered)} {encoding}"])
                else:
                    groups.append([retired, f"W {address:016X} 8 1 {encoding}"])
        records = [record for group in groups for record in group]
        ensure(workload.check(records, program.sites, symbols) == encoding,
               "the three pairs must alternate between the same two granules")

        bad = [("missing setup", records[2:]), ("missing exit", records[:-1]),
               ("wrong slot", [record.replace(f"{scratch + 8:016X}", f"{scratch:016X}")
                               for record in records]),
               ("wrong result tag", [record.replace(f"X 13 {int(not filtered)}", f"X 13 {int(filtered)}")
                                     for record in records]),
               ("missing pair", [record for group in groups[:3] + groups[5:] for record in group]),
               ("early exit", [record for group in groups[:2] + groups[-1:] + groups[2:-1]
                               for record in group]),
               ("unexpected trap", [*records[:3], "T 0 2", *records[3:]])]
        for label, changed in bad:
            try:
                workload.check(changed, program.sites, symbols)
            except ValueError:
                continue
            raise AssertionError(f"generated workload accepted {label}")
    ensure(layouts[0] == layouts[1], "both arms must share their body and scratch layout")


def cases() -> list[Case]:
    return [
        Case("load-round-trip", _load_round_trip),
        Case("member-defaults", _member_defaults),
        Case("rewrite-fixpoint", _rewrite_fixpoint),
        Case("rewrite-updates-then-settles", _rewrite_updates_then_settles),
        Case("rewrite-drops-unknown-name", _rewrite_drops_unknown_name),
        Case("count-checks", _count_checks),
        Case("capability-traffic", _capability_traffic),
        Case("capability-traffic-controls", _capability_traffic_controls),
        Case("matched-capability-workloads", _matched_capability_workloads),
    ]
