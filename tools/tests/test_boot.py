# SPDX-License-Identifier: Apache-2.0
"""M7.1's boot harness: the roster reading, composition refusals, staleness and digests."""

import hashlib
import io
import json
import shutil
import sys
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import asm, assembly_sources, boot, copy_envelope, env, toolenv, trace
from vos.cli import boot as cli

ROOT = TOOLS.parent
FIXTURE = "tools/boot/fixture-recipe.json"
SOURCES = ("fixture-firmware.s", "fixture-kernel.s", "fixture-service.s")


def _refused[T](kind: type[Exception], fn: Callable[[], T], needle: str) -> None:
    try:
        fn()
    except kind as exc:
        ensure(needle in str(exc), f"refused for the wrong reason: {exc}")
    else:
        raise AssertionError(f"not refused; expected {kind.__name__} naming {needle!r}")


@contextmanager
def _scratch() -> Generator[Path]:
    """A throwaway root holding the configuration and the fixture's files."""
    parent = toolenv.environment(ROOT, sys.platform).parent / "boot-tests"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        root = Path(temporary)
        (root / "model" / "config").mkdir(parents=True)
        shutil.copyfile(ROOT / "model" / "config" / "verifiedos.json",
                        root / "model" / "config" / "verifiedos.json")
        (root / "tools" / "boot").mkdir(parents=True)
        for leaf in (*SOURCES, "fixture-roster.json", "fixture-recipe.json"):
            shutil.copyfile(ROOT / "tools" / "boot" / leaf, root / "tools" / "boot" / leaf)
        yield root


def _recipe_raw(root: Path) -> dict[str, object]:
    return cast("dict[str, object]", json.loads((root / FIXTURE).read_text(encoding="utf-8")))


def _members(raw: dict[str, object]) -> list[dict[str, object]]:
    return cast("list[dict[str, object]]", raw["members"])


def _write(root: Path, name: str, raw: dict[str, object]) -> str:
    relative = f"tools/boot/{name}.json"
    (root / relative).write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8",
                                 newline="\n")
    return relative


def _compose(root: Path, relative: str) -> dict[str, object]:
    return boot.compose(root, boot.load_recipe(root, relative), root / "out")


# --- the roster ---------------------------------------------------------------------


def _contract_roster_reads() -> None:
    roster = boot.load_roster(ROOT, boot.CONTRACT)
    ids = [m.id for m in roster.members]
    ensure(ids[:2] == ["rot-firmware", "mmode-firmware"],
           f"the chain opens with the RoT and the M-mode firmware (R-09-002): {ids}")
    images = roster.image_members()
    ensure([m.rank for m in images] == list(range(1, len(images) + 1)),
           "image ranks run from one without a gap")
    ensure([m.id for m in images][:3] == ["mmode-firmware", "kernel", "supervisor"],
           "firmware, kernel and the supervision tree are entered first")
    by_id = roster.by_id()
    for member in ("supervisor", "admission", "composer", "copy-service"):
        ensure(by_id[member].owner == "M7.1",
               f"M7.1 owns the executable product for {member}")
    ensure({m.kind for m in roster.members} <= set(boot.KINDS), "kinds are the closed set")
    # R-10-022: storage invokes seal/open and never holds the keys, so the crypto core is a
    # compartment of the image, started before the member that calls it.
    crypto, storage = by_id["crypto-core"], by_id["storage"]
    ensure(crypto.kind == "image" and crypto.rank is not None and storage.rank is not None
           and crypto.rank < storage.rank,
           f"the crypto core is an image member entered before storage: {crypto}")
    ensure(crypto.status == storage.status == "partial"
           and crypto in roster.blocking() and storage in roster.blocking(),
           "target components still need an installed two-instance storage and crypto product")


def _roster_refusals() -> None:
    text = (ROOT / boot.CONTRACT).read_text(encoding="utf-8")
    row = "| `kernel` | `image` | 2 |"
    ensure(row in text, "the refusal cases below edit a row the contract still carries")
    for edited, needle in (
            (text.replace("| Member | Kind |", "| Member | Class |"), "header"),
            (text.replace(row, "| `kernel` | `daemon` | 2 |"), "kind"),
            (text.replace(row, "| `kernel` | `offline` | 2 |"), "carries a rank"),
            (text.replace(row, "| `kernel` | `linked` | 2 |"), "kind 'linked'"),
            (text.replace(row, "| `kernel` | `image` | 1 |"), "rank 1"),
            (text.replace("| `storage` |", "| `kernel` |"), "declared twice"),
            (text.replace(row, "| `kernel` | `image` | two |"), "neither"),
            (text.replace(row, "| `kernel` | `image` | 2 | extra |"), "cells"),
            (text.replace(boot.ROSTER_HEADING, "## 2. Roster"), "heading")):
        ensure(edited != text, f"the edit for {needle!r} applied")
        _refused(boot.RecipeError, lambda edited=edited: boot.parse_contract_roster(edited),
                 needle)
    fixture = json.loads((ROOT / "tools/boot/fixture-roster.json").read_text(encoding="utf-8"))
    fixture["members"][0]["status"] = "executable"
    _refused(boot.RecipeError,
             lambda: boot.parse_json_roster(json.dumps(fixture).encode(), "fixture"),
             "fixture roster")
    _refused(boot.RecipeError,
             lambda: boot.parse_json_roster(b'{"schema_version": 1, "name": "a", "name": "b",'
                                            b' "members": []}', "doubled"), "duplicate")
    with _scratch() as root:
        (root / "roster.md").write_bytes(b"## 2. The roster\n\xff\n")
        _refused(boot.RecipeError, lambda: boot.load_roster(root, "roster.md"), "utf-8")


# --- the recipe ---------------------------------------------------------------------


def _recipe_refusals() -> None:
    base = _recipe_raw(ROOT)

    def parse(edit: Callable[[dict[str, object]], None]) -> None:
        raw = json.loads(json.dumps(base))
        edit(raw)
        boot.parse_recipe(json.dumps(raw).encode(), "edited")

    def admission(raw: dict[str, object]) -> None:
        raw["admission"] = "record.json"

    def producer(raw: dict[str, object]) -> None:
        _members(raw)[0]["producer"] = "ccomp"

    def address(raw: dict[str, object]) -> None:
        _members(raw)[0]["text_base"] = 2147483648

    def unknown(raw: dict[str, object]) -> None:
        raw["linker_script"] = "none"

    def missing(raw: dict[str, object]) -> None:
        del raw["tohost"]

    def digest(raw: dict[str, object]) -> None:
        cast("dict[str, object]", raw["expected"])["event_sha256"] = "A" * 64

    def zero_limit(raw: dict[str, object]) -> None:
        raw["inst_limit"] = 0

    for edit, needle in ((admission, "admission"), (producer, "producer"),
                         (address, "hexadecimal"), (unknown, "unknown linker_script"),
                         (missing, "missing tohost"), (digest, "event_sha256"),
                         (zero_limit, "inst_limit")):
        _refused(boot.RecipeError, lambda edit=edit: parse(edit), needle)
    parse(lambda raw: None)


def _fixture_composes_to_the_measured_image() -> None:
    recipe = boot.load_recipe(ROOT, FIXTURE)
    ensure(recipe.expected is not None, "the fixture recipe carries its reference digests")
    expected = cast("boot.Expected", recipe.expected)
    parent = toolenv.environment(ROOT, sys.platform).parent / "boot-tests"
    parent.mkdir(parents=True, exist_ok=True)
    images = []
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        for attempt in ("first", "second"):
            record = boot.compose(ROOT, recipe, Path(temporary) / attempt)
            images.append(cast("dict[str, str]", record["image"])["sha256"])
            ensure(record["accepted"] is False, "a fixture composition is never accepted")
            joins = " ".join(cast("list[str]", record["open"]))
            ensure("fixture members stand in" in joins and "admission record" in joins,
                   f"the record names what keeps it open: {joins}")
    ensure(images[0] == images[1], "composition is deterministic")
    ensure(images[0] == expected.image_sha256,
           f"the host composes the image the golden emulator was measured on: {images[0]}")


def _membership_refusals() -> None:
    contract = boot.load_roster(ROOT, boot.CONTRACT)
    fixture = boot.load_roster(ROOT, "tools/boot/fixture-roster.json")
    recipe = boot.load_recipe(ROOT, FIXTURE)

    def with_members(ids: list[str]) -> boot.Recipe:
        members = {m.id: m for m in recipe.members}
        template = recipe.members[0]
        chosen = tuple(members.get(i, boot.RecipeMember(i, "asm", template.source,
                                                         template.text_base,
                                                         template.data_base, {}))
                       for i in ids)
        return boot.Recipe(recipe.path, recipe.name, recipe.roster, recipe.configuration,
                           recipe.inst_limit, recipe.tohost, chosen, recipe.expected)

    boot.check_membership(recipe, fixture)
    ids = [m.id for m in recipe.members]
    cases = ((with_members([ids[0], ids[0], ids[1], ids[2]]), fixture, "composed twice"),
             (with_members([*ids, "stranger"]), fixture, "not a member"),
             (with_members(ids[:2]), fixture, "missing member fixture-service"),
             (with_members([ids[1], ids[0], ids[2]]), fixture, "contradicts"),
             (with_members(["kernel"]), contract, "partial"),
             (with_members(["rot-firmware"]), contract, "`rot` member"),
             (with_members(["admission"]), contract, "`offline` member"))
    for candidate, roster, needle in cases:
        _refused(boot.RefusalError, lambda c=candidate, r=roster: boot.check_membership(c, r),
                 needle)
    _refused(boot.RefusalError, lambda: boot.check_membership(with_members(["kernel"]), contract),
             "executable owner M4.4")


def _placement_refusals() -> None:
    def refused(edit: Callable[[Path, dict[str, object]], None], needle: str) -> None:
        with _scratch() as root:
            raw = _recipe_raw(root)
            edit(root, raw)
            relative = _write(root, "edited", raw)
            _refused(boot.RefusalError, lambda: _compose(root, relative), needle)
            ensure(not (root / "out" / "record.json").exists(),
                   "a refused composition leaves no record")

    def overlap(_: Path, raw: dict[str, object]) -> None:
        _members(raw)[1]["text_base"] = "0x80000010"

    def outside(_: Path, raw: dict[str, object]) -> None:
        # The firmware is the member with data, and an empty extent places nothing.
        _members(raw)[0]["data_base"] = "0x10000"

    def io_text(_: Path, raw: dict[str, object]) -> None:
        _members(raw)[2]["text_base"] = "0x2000000"

    def tohost_misaligned(_: Path, raw: dict[str, object]) -> None:
        raw["tohost"] = "0x8000f004"

    def tohost_on_data(_: Path, raw: dict[str, object]) -> None:
        raw["tohost"] = "0x80008000"

    def import_absent(_: Path, raw: dict[str, object]) -> None:
        _members(raw)[0]["imports"] = {"kernel_entry": "nobody"}

    def import_tohost(_: Path, raw: dict[str, object]) -> None:
        _members(raw)[2]["imports"] = {"tohost": "fixture-firmware"}

    def import_self(_: Path, raw: dict[str, object]) -> None:
        _members(raw)[2]["imports"] = {"me": "fixture-service"}

    def defines_import(root: Path, _: dict[str, object]) -> None:
        path = root / "tools/boot/fixture-firmware.s"
        path.write_text(path.read_text(encoding="utf-8") + "kernel_entry:\n        nop\n",
                        encoding="utf-8", newline="\n")

    def late_start(root: Path, _: dict[str, object]) -> None:
        path = root / "tools/boot/fixture-service.s"
        text = path.read_text(encoding="utf-8").replace(
            "_start:\n", "        nop\n_start:\n", 1)
        path.write_text(text, encoding="utf-8", newline="\n")

    for edit, needle in ((overlap, "overlap"), (outside, "no MainMemory region"),
                         (io_text, "no MainMemory region"), (tohost_misaligned, "aligned"),
                         (tohost_on_data, "overlap"), (import_absent, "does not compose"),
                         (import_tohost, "the recipe owns it"), (import_self, "from itself"),
                         (defines_import, "imported from another unit"),
                         (late_start, "first byte of its text")):
        refused(edit, needle)

    # A source the harness cannot read is exit 2's class, not a refusal of the member.
    for damage in ("missing", "undecodable"):
        with _scratch() as root:
            service = root / "tools/boot/fixture-service.s"
            if damage == "missing":
                service.unlink()
            else:
                service.write_bytes(service.read_bytes() + b"\xff\n")
            _refused(boot.RecipeError, lambda root=root: _compose(root, FIXTURE),
                     "fixture-service: its source tools/boot/fixture-service.s is unreadable")
            ensure(not (root / "out" / "record.json").exists(),
                   f"a {damage} source leaves no record")


def _staleness() -> None:
    with _scratch() as root:
        recipe = boot.load_recipe(root, FIXTURE)
        out = root / "out"
        record = boot.compose(root, recipe, out)
        ensure(boot.stale(root, record, out) == [], "a fresh composition is not stale")
        ensure(boot.load_record(out) == json.loads(json.dumps(record)),
               "the record read back is the record written")
        # Refreshing the measured block moves nothing a composition reads.
        raw = _recipe_raw(root)
        cast("dict[str, object]", raw["expected"])["retired"] = 52
        _write(root, "fixture-recipe", raw)
        ensure(boot.stale(root, record, out) == [],
               "a changed expected block does not stale the composition it measured")
        raw["inst_limit"] = 99
        _write(root, "fixture-recipe", raw)
        found = boot.stale(root, record, out)
        ensure(len(found) == 1 and "stale recipe" in found[0], f"declaration change: {found}")
        raw["inst_limit"] = 100000
        _write(root, "fixture-recipe", raw)
        service = root / "tools/boot/fixture-service.s"
        service.write_text(service.read_text(encoding="utf-8") + "\n", encoding="utf-8",
                           newline="\n")
        found = boot.stale(root, record, out)
        ensure(found == [f"stale component fixture-service: {service} changed since "
                         f"composition"], f"one stale component, named: {found}")
        (out / "image.elf").write_bytes(b"not the image")
        roster = root / "tools/boot/fixture-roster.json"
        roster.write_text(roster.read_text(encoding="utf-8") + "\n", encoding="utf-8",
                          newline="\n")
        found = boot.stale(root, record, out)
        ensure(any("stale roster" in f for f in found) and any("stale image" in f for f in found),
               f"roster and image changes are both named: {found}")
        _refused(boot.RecipeError, lambda: boot.load_record(root / "nowhere"), "compose")
        # A record some other hand truncated is refused whole, by the field it lacks.
        for key, needle in (("recipe", "recipe"), ("members", "members"),
                            ("inputs_differ_from_revision", "inputs_differ_from_revision"),
                            ("image", "image")):
            damaged = {k: v for k, v in record.items() if k != key}
            (out / "record.json").write_text(json.dumps(damaged), encoding="utf-8")
            _refused(boot.RecipeError, lambda: boot.load_record(out),
                     f"unreadable boot record: {out / 'record.json'}: {needle}")


def _roster_identity() -> None:
    record: dict[str, object] = {"revision": "a" * 40, "inputs_differ_from_revision": False,
                                 "image": {"path": "image.elf", "sha256": "b" * 64},
                                 "composition_sha256": "c" * 64}
    identity, withheld = boot.roster_identity(record)
    ensure(withheld is None and identity == {"roster_revision": "a" * 40,
                                             "image_sha256": "b" * 64,
                                             "composition_sha256": "c" * 64},
           f"a clean record at a full revision names its image: {identity}, {withheld}")
    for edit, needle in ((("revision", ""), "not a full Git object ID"),
                         (("revision", "a" * 12), "not a full Git object ID"),
                         (("inputs_differ_from_revision", True), "differs from revision")):
        identity, withheld = boot.roster_identity({**record, edit[0]: edit[1]})
        ensure(identity is None and withheld is not None and needle in withheld,
               f"{edit}: the identity is withheld with its reason: {withheld}")
    produced = boot.producing_inputs(ROOT)
    ensure(len(produced) == len(set(produced))
           and set(produced) == {*assembly_sources.INPUTS, "tools/vos/boot.py", "tools/vos/jsonutil.py"}
           and {"tools/vos/asm.py", "tools/vos/image.py", "tools/cheriasm-pin.json", "tools/cheriasm/asm.py"}
           <= set(produced),
           f"the producing modules are bound as revision inputs: {produced}")
    with _scratch() as root:
        outside = boot.producing_inputs(root)
        ensure(all(Path(p).is_absolute() for p in outside),
               f"a module outside the root is named by its absolute path: {outside}")
        record = _compose(root, FIXTURE)
        ensure(record["inputs_differ_from_revision"] is True,
               "a scratch root holds no revision, so its inputs differ from any")


# --- the run ------------------------------------------------------------------------

TOHOST = 0x8000F000
ENTRIES = {0x80000000: "a", 0x80001000: "b"}


def _w(address: int, value: int, width: int = 8) -> str:
    return f"W {address:X} {width} 0 {value:0{2 * width}X}"


def _trace_lines(exit_value: int = 1, verdict: str = "SUCCESS") -> list[str]:
    return ["Entry point: 0x80000000",
            "I 0 0000000080000000 00000013",
            f"{_w(TOHOST, 0x0101 << 48 | ord('A'))}",
            "I 1 0000000080000004 00000073",
            "T 0 11",
            "I 2 0000000080001000 00000013",
            "X 5 0 0000000000000001",
            f"{_w(TOHOST, 0x0101 << 48 | ord('B'))}",
            f"{_w(TOHOST + 4, 0x12345678, 4)}",
            "I 3 0000000080001004 00000013",
            _w(TOHOST, exit_value),
            verdict]


def _projection() -> None:
    lines = _trace_lines()
    projection = boot.project(iter(lines), ENTRIES, TOHOST)
    ensure(projection.events == ["ENTER a", "HTIF 0 8 0101000000000041", "TRAP", "ENTER b",
                                 "HTIF 0 8 0101000000000042", "HTIF 4 4 12345678",
                                 "HTIF 0 8 0000000000000001", "EXIT 0"],
           f"events: {projection.events}")
    ensure(projection.retired == 4 and projection.records == 10,
           f"{projection.retired} retired over {projection.records} records")
    ensure(projection.trace_digest == trace.digest(trace.normalize_commit(lines)),
           "the fingerprint is the corpus's own digest over the same records")
    ensure(projection.console == b"AB" and projection.htif_exit == 0
           and projection.verdict == "SUCCESS", "the HTIF reading and the verdict")
    ensure(projection.event_log() == "".join(f"{e}\n" for e in projection.events).encode(),
           "the log is one LF-terminated line per event")
    ensure(projection.event_sha256 == hashlib.sha256(projection.event_log()).hexdigest(),
           "the event digest is the SHA-256 of the log's bytes")
    failed = boot.project(iter(_trace_lines(0x2B, "FAILURE: 21 (0x00000015)")), ENTRIES, TOHOST)
    ensure(failed.htif_exit == 21 and boot.verdict_code(failed.verdict) == 21,
           "the exit code is the payload shifted right by one, and the verdict agrees")
    ensure(boot.verdict_code("FAILURE: possible trap loop detected with MEPC=0x0") is None
           and boot.verdict_code(None) is None, "a verdict without a code states none")
    silent = boot.project(iter(_trace_lines()[:4]), ENTRIES, TOHOST)
    ensure(silent.events[-1] == "EXIT none" and silent.htif_exit is None,
           "no exit write is EXIT none")
    # The step that takes an interrupt is traced as a zero word at the saved PC with its
    # CSR writes and a `T 1` under it. Nothing is issued there, so an interrupt taken at
    # b's entry enters nothing until b's first instruction does.
    interrupted = ["I 0 0000000080000000 00000013",
                   "I 1 0000000080001000 00000000", "C 342 8000000000000007",
                   "S 31 1 0000000080001000", "T 1 7",
                   "I 2 0000000080000100 00000013",
                   "I 3 0000000080001000 00000013"]
    taken = boot.project(iter(interrupted), ENTRIES, TOHOST)
    ensure(taken.events == ["ENTER a", "TRAP", "ENTER b", "EXIT none"],
           f"an interrupt step enters no member: {taken.events}")
    ensure(taken.retired == 4, f"retired counts I records, the interrupt step's too: "
           f"{taken.retired}")
    # A zero word that was fetched and trapped synchronously was issued at its PC, so its
    # entry stays, ahead of the trap its own step took, and so does one the run ends on.
    illegal = boot.project(iter(["I 0 0000000080001000 00000000", "T 0 2",
                                 "I 1 0000000080000100 00000013"]), ENTRIES, TOHOST)
    ensure(illegal.events == ["ENTER b", "TRAP", "EXIT none"],
           f"a synchronous trap at an entry keeps its ENTER first: {illegal.events}")
    last = boot.project(iter(["I 0 0000000080001000 00000000"]), ENTRIES, TOHOST)
    ensure(last.events == ["ENTER b", "EXIT none"], f"a held entry is not lost: {last.events}")


def _observation(lines: list[str], console: bytes, *, returncode: int = 0,
                 timed_out: bool = False) -> boot.Observation:
    return boot.Observation(boot.project(iter(lines), ENTRIES, TOHOST), console, returncode,
                            timed_out, 0.01)


RECORD: dict[str, object] = {"members": [{"id": "a", "entry": "0x80000000"},
                                         {"id": "b", "entry": "0x80001000"}]}


def _run_findings() -> None:
    clean = _observation(_trace_lines(), b"AB")
    ensure(boot.run_findings(clean, RECORD) == [], "a clean run has no finding")
    ensure(boot.entries_of(RECORD) == ENTRIES, "entries come from the record")
    for observation, needle in (
            (_observation(_trace_lines(), b"AX"), "console file"),
            (_observation(_trace_lines(verdict="FAILURE: 3 (0x3)"), b"AB"), "disagrees"),
            (_observation(_trace_lines(exit_value=7, verdict="FAILURE: 3 (0x3)"), b"AB"),
             "HTIF exit 3"),
            (_observation(_trace_lines()[:4], b"A"), "no HTIF exit"),
            (_observation(_trace_lines(), b"AB", timed_out=True), "timeout"),
            (_observation(_trace_lines(), b"AB", returncode=1), "process exited 1"),
            (_observation(_trace_lines(), b"AB", returncode=-11), "killed by signal 11")):
        found = boot.run_findings(observation, RECORD)
        ensure(any(needle in f for f in found), f"{needle!r} not among {found}")
    stopped = boot.run_findings(_observation(_trace_lines(), b"AB", returncode=-9,
                                             timed_out=True), RECORD)
    ensure(not any("process" in f for f in stopped),
           f"the timeout's own kill is the timeout finding and not a second one: {stopped}")
    order: dict[str, object] = {"members": [{"id": "b", "entry": "0x80001000"},
                                            {"id": "a", "entry": "0x80000000"}]}
    ensure(boot.boot_order(clean.projection.events, order)
           == ["first entries a, b do not follow the composed order b, a"], "boot order")
    absent: dict[str, object] = {"members": [*cast("list[object]", RECORD["members"]),
                                             {"id": "c", "entry": "0x80002000"}]}
    ensure(boot.boot_order(clean.projection.events, absent) == ["member c was never entered"],
           "a member never entered is named")


def _against_expected() -> None:
    clean = _observation(_trace_lines(), b"AB")
    expected = boot.Expected("e" * 64, clean.console_sha256, clean.projection.event_sha256,
                             len(clean.projection.events), clean.projection.trace_digest,
                             clean.projection.retired)
    ensure(boot.expected_block(clean, "e" * 64) == vars(expected),
           "the refreshed block carries exactly the expectation's fields")
    ensure(boot.against_expected(clean, "e" * 64, expected) == [], "a matching run")
    ensure(boot.against_expected(clean, "e" * 64, None)
           == ["the recipe records no expected digests"], "no expectation is a finding")
    moved = boot.against_expected(clean, "f" * 64, expected)
    ensure(len(moved) == 1 and "measured on image" in moved[0],
           f"a changed image is an expectation to refresh, not a mismatch: {moved}")
    for observation, needle in ((_observation(_trace_lines(), b"AC"), "console digest"),
                                (_observation(_trace_lines(verdict="SUCCESS!"), b"AB"), None),
                                (_observation(_trace_lines(exit_value=3), b"AB"),
                                 "event digest")):
        found = boot.against_expected(observation, "e" * 64, expected)
        if needle is None:
            ensure(found == [], f"the verdict line is not part of any digest: {found}")
        else:
            ensure(any(needle in f for f in found), f"{needle!r} not among {found}")
    shifted = _trace_lines()
    shifted.insert(6, "X 6 0 0000000000000002")
    found = boot.against_expected(_observation(shifted, b"AB"), "e" * 64, expected)
    ensure(len(found) == 1 and "commit trace" in found[0],
           f"a record the event log does not read still moves the fingerprint: {found}")


_FAKE = '''
import hashlib, json, sys, time
from pathlib import Path

plan = json.load(open(sys.argv[1], encoding="utf-8"))
args = sys.argv[2:]
if expected := plan.get("input_digests"):
    paths = (Path(args[args.index("--config") + 1]), Path(args[-1]))
    assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths] == expected
with open(args[args.index("--terminal-log") + 1], "wb") as console:
    console.write(plan["console"].encode())
time.sleep(plan.get("sleep", 0))
for line in plan["lines"]:
    print(line, flush=True)
sys.exit(plan.get("exit", 0))
'''


def _fake_emulator() -> None:
    parent = toolenv.environment(ROOT, sys.platform).parent / "boot-tests"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        here = Path(temporary)
        fake = here / "fake.py"
        fake.write_text(_FAKE, encoding="utf-8", newline="\n")
        plan = here / "plan.json"
        plan.write_text(json.dumps({"console": "AB", "lines": _trace_lines()}),
                        encoding="utf-8")
        console = here / "console.log"
        argv = [sys.executable, str(fake), str(plan), "--terminal-log", str(console)]
        observation = boot.boot_image(argv, console, ENTRIES, TOHOST, 60,
                                      here / "trace.log")
        ensure(observation.returncode == 0 and not observation.timed_out,
               f"the fake ran: {observation.returncode}")
        ensure(boot.run_findings(observation, RECORD) == [], "the streamed run is clean")
        ensure(observation.console == b"AB", "the console file is read after the run")
        kept = (here / "trace.log").read_text(encoding="utf-8").splitlines()
        ensure(kept == _trace_lines(), "the kept trace is the stream, whole")
        # SUCCESS and an HTIF exit 0 on the stream, then a nonzero exit of the process.
        plan.write_text(json.dumps({"console": "AB", "lines": _trace_lines(), "exit": 3}),
                        encoding="utf-8")
        crashed = boot.boot_image(argv, console, ENTRIES, TOHOST, 60)
        ensure(crashed.returncode == 3 and crashed.projection.verdict == "SUCCESS"
               and crashed.projection.htif_exit == 0, "the fake exited 3 after SUCCESS")
        ensure(boot.run_findings(crashed, RECORD)
               == ["the emulator process exited 3, whatever its output said"],
               f"the process's own exit is held: {boot.run_findings(crashed, RECORD)}")
        plan.write_text(json.dumps({"console": "", "lines": [], "sleep": 30}), encoding="utf-8")
        slow = boot.boot_image(argv, console, ENTRIES, TOHOST, 0.5)
        ensure(slow.timed_out and slow.wall_seconds < 20,
               f"a run past its timeout is stopped and says so: {slow.wall_seconds}")
        ensure(any("timeout" in f for f in boot.run_findings(slow, RECORD)),
               "the timeout is a finding")

    with _scratch() as root:
        recipe = boot.load_recipe(root, FIXTURE)
        clean = _observation(_trace_lines(), b"AB")
        block = boot.expected_block(clean, "e" * 64)
        ensure(boot.refresh_expected(root, recipe, block), "the block is rewritten")
        ensure(not boot.refresh_expected(root, recipe, block), "a second refresh moves nothing")
        reread = boot.load_recipe(root, FIXTURE)
        ensure(reread.expected is not None and reread.expected.retired == 4
               and reread.members == recipe.members, "only the measured block moved")


# --- the assembler's placement ------------------------------------------------------


def _assembler_placement() -> None:
    source = (ROOT / "corpus" / "base-integer.s").read_text(encoding="utf-8")
    default = asm.Assembler(source, "base-integer.s").assemble()
    explicit = asm.Assembler(source, "base-integer.s", text_base=asm.TEXT_BASE,
                             data_base=asm.DATA_BASE, externals={}).assemble()
    ensure([bytes(s.data) for s in default[0]] == [bytes(s.data) for s in explicit[0]]
           and default[1:] == explicit[1:], "the defaults are the lone program's placement")
    unit = ("        .text\n_start:\n        la c5, neighbour\n        cjr c5\n"
            "        .data\nhere:\n        .dword neighbour\n")
    sections, symbols, entry = asm.Assembler(
        unit, "unit.s", text_base=0x80004000, data_base=0x8000C000,
        externals={"neighbour": 0x80001000}).assemble()
    ensure(entry == 0x80004000 and sections[0].addr == 0x80004000
           and sections[1].addr == 0x8000C000, "the unit lands where the composer placed it")
    ensure(int.from_bytes(bytes(sections[1].data[:8]), "little") == 0x80001000,
           "an import evaluates to the neighbour's address")
    ensure("neighbour" not in symbols and symbols["here"] == (".data", 0x8000C000),
           "an import is not a symbol of this unit")
    _refused(asm.AsmError, lambda: asm.Assembler("neighbour:\n        nop\n", "unit.s",
                                                 externals={"neighbour": 4}).assemble(),
             "imported from another unit")
    _refused(asm.AsmError, lambda: asm.Assembler("        la c5, stranger\n", "unit.s",
                                                 externals={}).assemble(), "no symbol stranger")


# --- the command --------------------------------------------------------------------


def _cli(argv: list[str]) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out):
        code = cli.main(argv)
    return code, out.getvalue()


def _command() -> None:
    code, said = _cli(["roster"])
    ensure(code == 0 and "OPEN boot roster" in said and "partial" in said,
           f"the contract's roster reads and says it is blocked: {said}")
    code, said = _cli(["roster", "--roster", "tools/boot/missing.json"])
    ensure(code == 2, f"an unreadable roster is exit 2: {said}")
    parent = toolenv.environment(ROOT, sys.platform).parent / "boot-tests"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        out = Path(temporary) / "out"
        code, said = _cli(["compose", FIXTURE, "--out", str(out)])
        ensure(code == 0 and "ok boot compose" in said and "open: fixture members" in said,
               f"the fixture composes: {said}")
        missing = str(Path(temporary) / "no-such-emulator")
        code, said = _cli(["run", FIXTURE, "--out", str(out), "--simulator", missing])
        ensure(code == 2 and "no golden emulator" in said, f"no emulator is exit 2: {said}")
        code, said = _cli(["run", FIXTURE, "--out", str(Path(temporary) / "empty")])
        ensure(code == 2 and "compose the recipe first" in said,
               f"no record is exit 2: {said}")
        (out / "record.json").write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
        code, said = _cli(["run", FIXTURE, "--out", str(out), "--simulator", missing])
        ensure(code == 2 and "unreadable boot record" in said and "Traceback" not in said,
               f"a record without its fields is exit 2: {said}")
    code, said = _cli(["compose", "tools/boot/no-such-recipe.json", "--out", "unused"])
    ensure(code == 2, f"an unreadable recipe is exit 2: {said}")


def _run_input_bindings() -> None:
    with _scratch() as root:
        out = root / "out"
        recipe_path = root / FIXTURE
        recipe = boot.load_recipe(root, FIXTURE)
        service = root / recipe.members[-1].source
        with service.open("a", encoding="utf-8") as source:
            source.write("\n.data\nempty_data:\n")
        record = boot.compose(root, recipe, out)
        record_path = out / "record.json"
        record_sha = boot.digest_file(record_path)
        configuration = root / recipe.configuration
        elf = out / "image.elf"
        config_bytes, elf_bytes = configuration.read_bytes(), elf.read_bytes()
        fake = root / "fake.py"
        fake.write_text(_FAKE, encoding="utf-8")
        plan = root / "plan.json"
        entries = tuple(boot.entries_of(record))
        _refused(ValueError, lambda: copy_envelope.read_fixed_loads(elf_bytes), "load segment extent")
        loads = copy_envelope.read_fixed_loads(elf_bytes, allow_empty_loads=True)
        words = [int.from_bytes(next(segment.data[:4] for segment in loads.segments
                                     if segment.address == entry), "little") for entry in entries]
        instructions = [f"I {index} {entry:016X} {word:08X}"
                        for index, (entry, word) in enumerate(zip(entries, words, strict=True))]
        terminal = [_w(recipe.tohost, 1), "SUCCESS"]
        lines = [*instructions, *terminal]

        def write_plan(output: list[str]) -> None:
            plan.write_text(json.dumps({"console": "", "lines": output,
                                        "input_digests": [boot.digest_bytes(config_bytes),
                                                          boot.digest_bytes(elf_bytes)]}),
                            encoding="utf-8")

        write_plan(lines)
        simulator = root / "simulator"
        simulator.write_bytes(b"selected process")
        argv = ["run", FIXTURE, "--out", str(out), "--simulator", str(simulator)]
        observe = boot.boot_image
        type LaunchInputs = tuple[Path, dict[int, str], int, float, Path | None]

        def launch(command: list[str], console_path: Path, entries: dict[int, str],
                   tohost: int, timeout: float, trace_path: Path | None, *,
                   image_word: Callable[[int], int | None], strict_trace: bool) -> boot.Observation:
            return observe([sys.executable, str(fake), str(plan), *command[1:]],
                           console_path, entries, tohost, timeout, trace_path,
                           image_word=image_word, strict_trace=strict_trace)

        def substituted(command: list[str], *args: *LaunchInputs,
                        image_word: Callable[[int], int | None], strict_trace: bool) -> boot.Observation:
            configuration.write_bytes(b"different configuration during launch")
            elf.write_bytes(b"different image during launch")
            try:
                return launch(command, *args, image_word=image_word, strict_trace=strict_trace)
            finally:
                configuration.write_bytes(config_bytes)
                elf.write_bytes(elf_bytes)

        with patch.object(cli.corpus, "find_root", return_value=root):
            with patch.object(boot, "boot_image", side_effect=substituted):
                code, said = _cli([*argv, "--refresh"])
            ensure(code == 0, f"staged launch did not reach the exact inputs: {said}")
            checked = recipe_path.read_bytes()
            with patch.object(boot, "boot_image", side_effect=launch):
                code, said = _cli(argv)
            ensure(code == 0, f"clean replay refused: {said}")

            old_digest = json.loads((out / "run.json").read_bytes())["trace_digest"]
            gap = [lines[0], lines[1].replace("I 1 ", "I 4 ", 1), *lines[2:]]
            write_plan(gap)
            with patch.object(boot, "boot_image", side_effect=launch):
                code, said = _cli(argv)
            result = json.loads((out / "run.json").read_bytes())
            ensure(code == 1 and "instruction order 1" in said and result["trace_digest"] == old_digest,
                   f"instruction order must be checked before normalization: {said}")

            repeated = [lines[0], lines[1].replace("I 1 ", "I 0 ", 1), *lines[2:]]
            controls = (
                (gap, "instruction order 1"),
                (repeated, "instruction order 1"),
                ([f"I 0 {entries[0]:016X} {words[0] ^ 1:08X}", *lines[1:]], "entry instruction"),
                ([*instructions, f"I 3 {entries[-1] + 4:016X} 00000000", *terminal],
                 "differs from fixed image"),
                ([*instructions, f"I 3 {recipe.tohost:016X} 00000013", *terminal],
                 "outside aligned fixed image code"),
                ([*lines[:-2], "C 300 truncated", *terminal], "malformed commit trace record"),
                (["C 300 0000000000000000", *lines], "effect precedes its instruction"),
                ([*lines, "I 3 0000000080002004 00000013"], "record after emulator verdict"),
                ([*lines, "FAILURE: 1 (0x1)"], "repeated emulator verdict"),
            )
            with patch.object(boot, "boot_image", side_effect=launch):
                for output, needle in controls:
                    write_plan(output)
                    code, said = _cli([*argv, "--refresh", "--keep-trace"])
                    ensure(code == 1 and needle in said and "--refresh refused" in said, said)
                    ensure(recipe_path.read_bytes() == checked, "trace refusal changed the reviewed recipe")
                    ensure((out / "trace.log").read_text(encoding="utf-8").splitlines() == output,
                           "trace refusal should preserve the complete output for review")
            write_plan(lines)

            def staged_change(command: list[str], *args: *LaunchInputs,
                              image_word: Callable[[int], int | None], strict_trace: bool) -> boot.Observation:
                observation = launch(command, *args, image_word=image_word, strict_trace=strict_trace)
                Path(command[-1]).write_bytes(b"different staged image")
                return observation

            with patch.object(boot, "boot_image", side_effect=staged_change):
                code, said = _cli([*argv, "--refresh"])
            ensure(code == 1 and "staged boot inputs changed during the run" in said, said)
            ensure(recipe_path.read_bytes() == checked, "staged drift changed the reviewed recipe")

            for target, needle in ((configuration, "stale configuration"), (elf, "stale image"),
                                   (root / recipe.roster, "stale roster"),
                                   (root / recipe.members[0].source, "stale component"),
                                   (record_path, "record.json changed during the run"),
                                   (recipe_path, "fixture-recipe.json changed during the run"),
                                   (simulator, "simulator changed during the run")):
                original = target.read_bytes()

                def persistent_change(command: list[str], *args: *LaunchInputs, strict_trace: bool,
                                      image_word: Callable[[int], int | None],
                                      path: Path = target,
                                      snapshot: bytes = original) -> boot.Observation:
                    observation = launch(command, *args, image_word=image_word, strict_trace=strict_trace)
                    path.write_bytes(snapshot + b" ")
                    return observation

                with patch.object(boot, "boot_image", side_effect=persistent_change):
                    code, said = _cli([*argv, "--refresh"])
                ensure(code == 1 and needle in said and "--refresh refused" in said, said)
                result = json.loads((out / "run.json").read_bytes())
                ensure(result["record_sha256"] == record_sha and result["roster_identity"] is None,
                       f"drift changed the recorded identity: {result}")
                ensure(recipe_path.read_bytes() == (checked + b" " if target == recipe_path else checked),
                       f"drift in {target.name} replaced the reviewed recipe")
                target.write_bytes(original)

            stale = boot.stale

            def change_before_staging(root: Path, record: dict[str, object],
                                      out: Path) -> list[str]:
                findings = stale(root, record, out)
                elf.write_bytes(b"changed after staleness check")
                return findings

            with (patch.object(boot, "stale", side_effect=change_before_staging),
                  patch.object(boot, "boot_image") as process):
                code, said = _cli([*argv, "--refresh"])
            ensure(code == 1 and "stale image" in said and not process.called, said)
            ensure(recipe_path.read_bytes() == checked, "prelaunch drift changed the reviewed recipe")


def _golden_emulator() -> None:
    """The tracked fixture boots on this lane's emulator to its recorded digests."""
    environment = env.load()
    out = environment.lane_root / "boot-tests" / "fixture"
    code, said = _cli(["compose", FIXTURE, "--out", str(out)])
    ensure(code == 0, f"fixture compose refused: {said}")
    code, said = _cli(["run", FIXTURE, "--out", str(out), "--timeout", "120",
                       "--simulator", str(environment.simulator)])
    ensure(code == 0, f"the fixture's reference run reproduces: {said}")


def cases() -> list[Case]:
    return [Case("contract-roster-reads", _contract_roster_reads),
            Case("roster-refusals", _roster_refusals),
            Case("recipe-refusals", _recipe_refusals),
            Case("fixture-composes-to-the-measured-image", _fixture_composes_to_the_measured_image),
            Case("membership-refusals", _membership_refusals),
            Case("placement-refusals", _placement_refusals),
            Case("staleness", _staleness),
            Case("roster-identity-and-producing-inputs", _roster_identity),
            Case("projection-and-digests", _projection),
            Case("run-findings", _run_findings),
            Case("against-expected", _against_expected),
            Case("fake-emulator-stream-timeout-and-refresh", _fake_emulator),
            Case("assembler-placement-and-imports", _assembler_placement),
            Case("command-exits", _command),
            Case("run-binds-staged-inputs-and-refuses-drift", _run_input_bindings),
            Case("golden-emulator-reproduces-the-fixture", _golden_emulator,
                 slow=True, lane="toolchain")]
