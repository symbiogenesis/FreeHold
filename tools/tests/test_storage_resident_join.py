# SPDX-License-Identifier: Apache-2.0
"""Controls for the [live storage import adapter](../vos/storage_resident_join.py)."""

import hmac
import json
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import dialect, image, storage_resident_controls, storage_resident_tree, trace
from vos import storage_resident_join as resident
from vos import storage_resident_pio as pio
from vos import storage_resident_publication as publication
from vos.holdfast_packet_caller import _data_capability

_ROOT = TOOLS.parent


def _refuses(action: Callable[[], object], text: str) -> None:
    try:
        action()
    except ValueError as exc:
        ensure(text in str(exc), f"wrong rejection: {exc}")
    else:
        raise AssertionError(f"accepted {text}")


def _imports() -> None:
    raw = """.text
test:
 cjal cra, vos_crypto_core_domain_binding
 cjal cra, vos_crypto_core_domain_binding
 cjal cra, vos_crypto_core_keyed_digest
.globl vos_crypto_core_domain_binding
vos_crypto_core_domain_binding:
 transcript_only
.globl vos_crypto_core_keyed_digest
vos_crypto_core_keyed_digest:
 transcript_only
.globl vos_storage_typed_lookup
vos_storage_typed_lookup:
 ret
resident_entry:
 ret
"""
    source = (_ROOT / "components/storage/test/resident_imports.s").read_text(encoding="utf-8")
    linked = resident._client_stream(raw, source)
    ensure("transcript_only" not in linked, "transcript code survived")
    client = resident._assemble(linked, 0x80620000)
    ensure("resume_digest" in client.symbols and "resume_binding" in client.symbols,
           "missing sentry return links")
    _refuses(lambda: resident._client_stream(raw.replace(" cjal", " call"), source), "call sites")
    _refuses(lambda: resident._client_stream(raw.replace(" transcript_only", ".globl other"), source),
             "transcript definitions")
    _refuses(lambda: resident._client_stream(raw + raw, source), "ambiguous storage imports")
    verify = """ cjal cra, vos_crypto_core_domain_binding
 cjal cra, vos_crypto_core_keyed_digest
 cjal cra, vos_crypto_core_keyed_digest
 cjal cra, resident_open
 cjal cra, vos_crypto_core_verify_commit_mac
"""
    checked = raw.replace("test:\n", "test:\n" + verify).replace(
        ".globl vos_storage_typed_lookup", ".globl vos_crypto_core_verify_commit_mac\n"
        "vos_crypto_core_verify_commit_mac:\n transcript_only\n.globl resident_open\nresident_open:\n"
        " transcript_only\n.globl vos_storage_typed_lookup")
    imports = source + "\n" + (_ROOT / "components/storage/test/resident_verify_import.s").read_text(encoding="utf-8")
    adapted = resident._client_stream(checked, imports, authenticated=True)
    labels = resident._assemble(adapted, 0x80640000).symbols
    ensure("transcript_only" not in adapted and "resume_verify" in labels and "resume_open" in labels,
           "missing protected verifier linkage")
    _refuses(lambda: resident._client_stream(checked, source), "transcript definitions")
    _refuses(lambda: resident._client_stream(raw, imports, authenticated=True), "transcript definitions")
    omitted = checked.replace(" cjal cra, vos_crypto_core_verify_commit_mac", "")
    _refuses(lambda: resident._client_stream(omitted, imports, authenticated=True), "call sites")
    bypass = checked.replace(" cjal cra, resident_open", " call resident_open")
    _refuses(lambda: resident._client_stream(bypass, imports, authenticated=True), "call sites")
    calls = " cjal cra, vos_crypto_core_verify_commit_mac\n"
    redo = checked.replace(calls, calls * 3)
    stream = resident._client_stream(redo, imports, authenticated=True, redo=True)
    protected = resident._assemble(stream, 0x80640000)
    entries = "\n".join(f"{name}:\n ret" for name in
                        (resident._BIND, resident._DIGEST, resident._VERIFY, resident._OPEN))
    core = resident._assemble(f".text\n_start:\n{entries}\n", 0x80610000)
    kernel = resident._kernel(0x80600000, protected, core, 0x80630220, None, 7,
                              authenticated=True, device=(0x40000000, 4096, b""), redo=True)
    ensure("repair" in kernel.symbols and "write_block" in kernel.symbols, "missing target repair")
    _refuses(lambda: resident._client_stream(redo, imports, authenticated=True), "call sites")
    for count in (1, 2, 4):
        changed = checked.replace(calls, calls * count)
        _refuses(lambda raw=changed: resident._client_stream(raw, imports, authenticated=True, redo=True), "call sites")


def _extent_open() -> None:
    core, rows = resident._rows(_ROOT, authenticated=True)
    base = 0x80600000
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),)
    seen = resident.PairedObserver(resident.Product(base, 0, 0, sections, {}, rows, "", ""))
    seen.slot = 0
    row = rows[1]
    request = row[260:260 + storage_resident_tree.OPEN_REQUEST]
    cp = bytes(storage_resident_tree.CHECKPOINT)
    plain = b"p" * storage_resident_tree.BLOCK
    volume = b"c" * storage_resident_tree.VOLUME
    tree = cp + plain + volume
    grant = resident._tree_inputs(rows[0], row, tree)
    ensure(row[:39] not in grant and request[16:55] not in grant and row[164:196] not in grant and
           row[196:228] not in grant and row[228:260] not in grant and
           len(grant) == 768 and plain not in grant, "successor material leaked before device read")
    _refuses(lambda: resident._tree_inputs(rows[0], row, tree[:-len(plain)] + plain), "successor plaintext")
    _refuses(lambda: resident._tree_inputs(rows[0], row, tree[:-39] + row[:39]), "successor plaintext")
    for field in (row[196:228], row[228:260]):
        _refuses(lambda value=field: resident._tree_inputs(rows[0], row, tree[:-32] + value), "successor plaintext")
    _refuses(lambda: resident._tree_inputs(rows[0], row, tree[:-1]), "invalid resident input size")
    ensure(request[-56:-48] == b"VOSEXTA1" and request[-48:-40] == row[116:124][::-1],
           "wrong typed extent domain")
    seen.payload = dict(enumerate(request))
    seen.payload[16] ^= 1
    seen.reply = dict(enumerate(bytes(39)))
    seen.registers[10] = (0, 0)
    seen.kind = resident._OPEN
    seen.output_address = base
    _refuses(lambda: seen._memory("W", (base, 1, 0, 99)), "protected extent output")
    seen.reply[0] = row[0]
    _refuses(seen._opened_extent, "verdict")
    seen.reply[0] = 0
    seen._opened_extent()
    seen.payload[16] ^= 1
    seen.reply = dict(enumerate(row[:39]))
    _refuses(seen._opened_extent, "verdict")
    seen.registers[10] = (0, 1)
    seen.payload[0] ^= 1
    _refuses(seen._opened_extent, "verdict")
    seen.payload[0] ^= 1
    seen._opened_extent()
    seen.open_output = (base, base + 64)
    seen.registers.update({12: (1, base), 13: (0, 39)})
    _refuses(seen._publication, "missing live")
    seen.counts["vos_crypto_core_open"] = 4
    seen.counts["vos_storage_typed_read_extent"] = 2
    seen.open_writes = [(base + i, 1, 0, b) for i, b in enumerate(row[:39])]
    _refuses(seen._publication, "missing live")
    seen.node_opens = [False, True]
    _refuses(seen._publication, "publication differs")
    seen.open_writes.append((base + 64, 8, 0, 39))
    seen.registers[12] = (1, base + 1)
    _refuses(seen._publication, "publication differs")
    seen.registers[12] = (1, base)
    _refuses(seen._publication, "successor admission")
    seen.admission = [(row[:39], row[196:228])] * 2 + [(row[64:228], rows[0][228:260])]
    _refuses(seen._publication, "successor admission")
    seen.admission[-1] = row[64:228], row[228:260]
    seen._publication()
    ensure(seen.published and seen.opens == [False, True], "extent publication lost")


def _windows() -> None:
    core, rows = resident._rows(_ROOT)
    ensure(len(rows) == 4 and rows[1][:39] == rows[3][:39] and rows[1][196:228] != rows[3][196:228],
           "new versions are not domain-separated")
    base = 0x80600000
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),
                image.FixedSection(".storage.switch", base, bytes(8), executable=True))
    product = resident.Product(base, base + 0x10000, base + 0x20000, sections, {}, rows, "", "")
    seen = resident.Observer(product)
    seen.feed("I", 1, (base, 0))
    _refuses(lambda: seen.feed("I", 3, (base + 4, 0)), "instruction order")
    _refuses(lambda: seen.feed("I", 2, (base + 4, 1)), "loaded word")
    _refuses(seen.finish, "incomplete protected storage trace")
    _refuses(lambda: seen.feed("R", None, (base + resident._KEYS, 4, 0, 0)), "slot access")
    seen.slot = 0
    seen.bank = base + resident._BANK
    seen.service = seen.bank + resident._SERVICES
    private = seen.bank + resident._SERVICES + 2048
    output = private + 96
    seen.registers = {10: (0, private), 11: (0, output), 12: (0, output), 13: (0, 0), 14: (0, 1)}
    seen._window(2)
    seen.feed("W", None, (private - 4, 4, 0, 1))
    seen.feed("W", None, (private, 4, 0, 1))
    seen.feed("W", None, (output, 1, 0, 7))
    ensure((seen.common, seen.private, seen.output) == (1, 1, [(0, 7)]), "resident writer attribution")
    _refuses(lambda: seen.feed("W", None, (private - 4, 8, 0, 1)), "undeclared resident write")
    _refuses(lambda: seen.feed("W", None, (output + resident._BANK, 1, 0, 7)), "undeclared resident write")
    seen.registers[14] = (0, 0)
    _refuses(lambda: seen._window(3), "wrong resident payload")


def _writers() -> None:
    core, rows = resident._rows(_ROOT)
    base = 0x80600000
    private = base + resident._BANK + resident._SERVICES + 2048
    for name, width in (("sb", 1), ("sh", 2), ("sw", 4), ("sd", 8), ("sc", 8)):
        word = dialect.encode(name, [3, -8, 4], base)
        sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),
                    image.FixedSection(".storage.switch", base, word.to_bytes(4, "little"), executable=True))
        product = resident.Product(base, 0, 0, sections, {}, rows, "", "")
        seen = resident.PairedObserver(product)
        seen.slot = 0
        seen.bank = base + resident._BANK
        seen.bounds = private, private + 96
        seen.active = True
        seen.feed("X", None, (3, 1, 0x123456789abcdef0))
        seen.feed("X", None, (4, 1, private + 8))
        seen.feed("I", 1, (base, word))
        value = 0x123456789abcdef0 & ((1 << (8 * width)) - 1)
        fields = (private, width, int(name == "sc"), value)
        _refuses(seen.finish, "missing retired resident store")
        _refuses(lambda s=seen: s.feed("I", 2, (base, 0)), "missing retired resident store")
        for index in range(len(fields)):
            altered = list(fields)
            altered[index] ^= 1
            _refuses(lambda s=seen, f=tuple(altered): s.feed("W", None, f), "unexpected resident store")
        seen.feed("W", None, fields)
        ensure(seen.writers == {"private": 1} and seen.charges == {"private": width}, name)
        _refuses(lambda s=seen, f=fields: s.feed("W", None, f), "unexpected resident store")
    _refuses(lambda: resident._store(dialect.encode("cbo.zero", [1], base)), "unsupported instruction")
    _refuses(lambda: resident._store(dialect.encode("csd", [3, 4, 5, 0], base)), "unsupported instruction")


def _paired_sources() -> None:
    storage = _ROOT / "components/storage"
    shared = resident._owner(storage, paired=True)
    roster = resident._owner(storage)
    ensure("static int receive(" in shared and "static int delivery(" not in shared, "wrong paired workload")
    ensure("static int delivery(" in roster and "static int receive(" not in roster, "roster workload drift")
    for text in (shared, roster):
        ensure(text.count("static int run_pair(") == text.count("int resident_entry(") == 1,
               "ambiguous resident client")
    authenticated = resident._owner(storage, paired=True, authenticated=True)
    ensure("return vos_typed_tree_lookup(" in authenticated and "Project the length" not in authenticated,
           "native lookup in authenticated client")
    ensure("return vos_typed_tree_lookup(" not in roster and "return vos_typed_tree_lookup(" not in shared,
           "retained roster or paired baseline changed")
    _refuses(lambda: resident._owner(storage, authenticated=True), "standalone paired")


def _device() -> None:
    """Challenge every transfer with a synthetic medium distinct at each sector."""
    for redo in (False, True):
        _check_transfers(redo)


def _check_transfers(redo: bool) -> None:
    first = [2, 3, 4, 5, 6, 7, 8, 9]
    first += [1, 20, 21, 22, 23, 28] if redo else [15, 16, 17, 28]
    blocks = first + [i + 32 for i in first]
    backing = b"".join(bytes([i]) * 128 for i in range(64))
    trees = (backing[:4096], backing[4096:])
    base, _, profile = pio.device(_ROOT / resident.PROFILE, trees)
    disk = json.loads(profile)["platform"]["blkdev"]
    ensure((disk["block_count"], disk["block_bytes"], bytes(disk["backing"])) == (64, 128, backing),
           "device profile did not preserve both volumes")
    _refuses(lambda: pio.device(_ROOT / resident.PROFILE, trees[:1]), "two-volume")
    addresses = (0x807c2300, 0x808c2300)
    events: list[pio.Effect] = [("R", base + i * 8, value) for i, value in enumerate((1, 128, 64, 0))]
    for i, block in enumerate(blocks):
        dst = addresses[i // len(first)] + 128 * (i % len(first))
        events.extend([("W", base + 40, block), ("W", base + 48, 1), ("R", base + 24, 1),
                       ("R", base + 24, 2), ("R", base + 32, 0)])
        value = int.from_bytes(bytes([block]) * 8, "little")
        for offset in range(0, 128, 8):
            events.extend([("R", base + 256 + offset, value), ("W", dst + offset, value)])
        events.append(("W", base + 56, 1))

    def verify(seq: list[pio.Effect]) -> list[int]:
        return pio.verify(seq, base, addresses, trees, redo=redo)

    ensure(verify(events) == blocks, "wrong block attribution")
    _refuses(lambda: pio.verify(events, base, addresses, trees, redo=not redo), "unexpected storage")
    for i, (kind, address, value) in enumerate(events):
        mutated = events.copy()
        mutated[i] = (kind, address, value ^ 1)
        _refuses(lambda altered=mutated: verify(altered), "unexpected storage")
    busy = events[:6] + [events[6]] * pio.POLL_LIMIT + events[7:]
    _refuses(lambda: verify(busy), "timeout")
    _refuses(lambda: verify(events[:-1]), "unexpected storage")
    _refuses(lambda: verify(events + events[-1:]), "surplus")
    _refuses(lambda: pio.verify(events, base, addresses, trees[::-1], redo=redo), "unexpected storage")


def _device_grants() -> None:
    core, rows = resident._rows(_ROOT, authenticated=True)
    base = 0x80600000
    bank = base + resident._BANK
    trees = (bytes(4096), bytes(4096))
    device = pio.device(_ROOT / resident.PROFILE, trees)
    load = dialect.encode("ld", [6, 0, 9], base + 4)
    words = (pio.FENCE, load, pio.FENCE)
    code = b"".join(word.to_bytes(4, "little") for word in words)
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),
                image.FixedSection(".storage.switch", base, code, executable=True))
    product = resident.Product(base, 0, 0, sections, {}, rows, "", "", trees, device)
    seen = resident.PairedObserver(product)
    seen.feed("I", 1, (base, pio.FENCE))
    _refuses(lambda: seen.feed("R", None, (device[0], 8, 0, 1)), "leading fence")
    seen.feed("I", 2, (base + 4, load))
    _refuses(lambda: seen.feed("R", None, (device[0], 4, 0, 1)), "device access")
    _refuses(lambda: seen.feed("R", None, (device[0], 8, 1, 1)), "device access")
    seen.feed("R", None, (device[0], 8, 0, 1))
    _refuses(lambda: seen.feed("I", 3, (base + 8, load)), "trailing fence")
    seen.feed("I", 3, (base + 8, pio.FENCE))
    seen.slot = 0
    _refuses(lambda: seen.feed("R", None, (device[0], 8, 0, 1)), "device access")
    _refuses(lambda: seen.feed("W", None, (seen.snapshot_addresses[1], 8, 0, 0)), "snapshot change")

    def call(entry: str, source: int, size: int, output: int, capacity: int) -> None:
        seen.kind = ""
        seen.edge = entry
        seen.bank = bank
        seen.registers.update({10: (1, _data_capability(base + resident._KEYS, 2048, 1)), 11: (0, 0),
                               12: (1, _data_capability(source, size, 1)), 13: (0, size),
                               14: (1, _data_capability(output, capacity, 2))})
        seen._entry(entry)

    source = bank + resident._CLIENT_STACK + 128
    node = bank + 1024
    request = storage_resident_tree.NODE_REQUEST
    _refuses(lambda: call(resident._OPEN, source, request, node, 39), "output grant")
    _refuses(lambda: call(resident._OPEN, source, request, node + resident._BANK, 320), "selected store")
    call(resident._OPEN, source, request, node, 320)
    _refuses(lambda: call(resident._OPEN, source, request, node + 8, 320), "changed reply")
    _refuses(lambda: call(resident._DIGEST, node, 320, source, 32), "authenticated leaf")
    seen.node_opens = [False, True]
    _refuses(lambda: call(resident._DIGEST, node + 8, 320, source, 32), "authenticated leaf")
    call(resident._DIGEST, node, 320, source, 32)


def _checkpoint_selection() -> None:
    """Keep both physical reads, both checks and the installed selection independent."""
    base = 0x80600000
    core, rows = resident._rows(_ROOT, authenticated=True)
    fixture = image.FixedSection(".storage.fixture", base + resident._KEYS, core)
    banks = tuple(image.FixedSection(f".storage.{i}.0", base + resident._BANK * (i + 1) + resident._ROWS,
                                    rows[i * 2] + rows[i * 2 + 1], writable=True) for i in range(2))
    profile = _ROOT / resident.PROFILE
    trees = (bytes(4096), bytes(4096))
    product = resident.Product(base, 0, 0, (fixture, *banks), {}, rows, "", "", trees, pio.device(profile, trees))
    variants = storage_resident_controls._recovery_cases(product, profile)
    ensure(len(variants) == 7 and len({p.device for _, p, _ in variants}) == 6,
           "independent selection control profiles")
    ensure(all(p.sections == product.sections for _, p, _ in variants[:-1]),
           "durable controls changed installed inputs")
    ensure(variants[-1][1].device == product.device and all(s.data[480] == 4 for s in variants[-1][1].sections[1:]),
           "stale generation control changed the authenticated medium")
    seen = resident.CheckpointObserver(product, (0, 0))
    seen.slot = 0
    seen.digest_bytes = 348
    seen.input_address = seen.snapshot_addresses[0]
    seen.output_address = seen.input_address + 348
    seen.payload = dict(enumerate(bytes(348)))
    seen.reply = dict(enumerate(bytes(32)))
    seen.registers[10] = (0, 1)
    _refuses(seen._verified_checkpoint, "copy grant")
    seen.registers[10] = (0, 0)
    seen._verified_checkpoint()
    _refuses(seen._verified_checkpoint, "copy grant")
    _refuses(lambda: seen._visit("checkpoint_result", 1), "missing copy")
    seen.input_address += 512
    _refuses(seen._verified_checkpoint, "copy grant")
    seen.output_address += 512
    seen._verified_checkpoint()
    seen.registers[10] = (0, 2)
    _refuses(lambda: seen._visit("checkpoint_result", 2), "selection")
    seen.registers[10] = (0, 0)
    seen._visit("checkpoint_result", 2)
    _refuses(lambda: seen._visit("checkpoint_result", 3), "selection")
    _refuses(lambda: seen._visit("edge_open", 3), "resident activity")
    _refuses(seen.finish, "incomplete protected")


def _checkpoint_lengths() -> None:
    """Each physical record determines the exact grant and adjacent MAC offset."""
    base = 0x80600000
    core, rows = resident._rows(_ROOT, authenticated=True)
    fixture = image.FixedSection(".storage.fixture", base + resident._KEYS, core)
    start = storage_resident_tree.SECTOR * storage_resident_tree.CHECKPOINT_SECTOR
    for generation, length in ((2, 300), (3, 348), (4, 380)):
        volume = bytearray(storage_resident_tree.VOLUME)
        volume[start + 32] = generation
        trees = (bytes(volume), bytes(volume))
        product = resident.Product(base, 0, 0, (fixture,), {}, rows, "", "", trees,
                                   pio.device(_ROOT / resident.PROFILE, trees))
        seen = resident.CheckpointObserver(product, (0, 0))
        seen.slot = 0
        seen.input_address = seen.snapshot_addresses[0]
        seen.output_address = seen.input_address + length
        seen.reply = dict(enumerate(bytes(32)))
        seen.registers[10] = (0, 0)
        seen.payload = dict(enumerate(volume[start:start + length]))
        seen.digest_bytes = length + 1
        _refuses(seen._verified_checkpoint, "copy grant")
        seen.digest_bytes = length
        seen.output_address += 1
        _refuses(seen._verified_checkpoint, "copy grant")
        seen.output_address -= 1
        seen._verified_checkpoint()
        ensure(seen.copies == [False], "accepted an empty checkpoint MAC")


def _publication_trace() -> None:
    """Exercise the trace checks before the block-by-block comparison."""
    base = publication._BASE
    device = 0x40000000
    load = dialect.encode("ld", [6, 0, 9], base + 4)
    store = dialect.encode("sd", [5, 0, 15], base + 12)
    words = [pio.FENCE, load, pio.FENCE, store]
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "publication.log"

        def observe(code: list[int], access: str = "8 0", end: bool = True) -> list[pio.Effect]:
            text = b"".join(word.to_bytes(4, "little") for word in code)
            lines = [f"I {i} {base + 4 * i:016X} {word:08X}" for i, word in enumerate(code)]
            lines.insert(2, f"R {device:X} {access} 1")
            if end:
                lines.append(f"W {publication._REPORT:X} 8 0 1")
            log.write_text("\n".join(lines), encoding="utf-8")
            return list(publication._effects(log, text, device, 4096, trace.CommitDigest()))

        ensure(observe(words) == [("R", device, 1), ("W", publication._REPORT, 1)], "wrong device trace")
        _refuses(lambda: observe([load, *words[1:]]), "leading publication fence")
        _refuses(lambda: observe([*words[:2], store, store]), "trailing publication fence")
        _refuses(lambda: observe(words, "4 0"), "width")
        _refuses(lambda: observe(words, "8 1"), "tag")
        _refuses(lambda: observe(words, end=False), "incomplete publication")


def _publication() -> None:
    """Check command data, barriers, block attribution and every byte of readback."""
    device = 0x40000000
    events: list[pio.Effect] = [("R", device + i * 8, value) for i, value in enumerate((1, 128, 64, 0))]
    done = [("R", device + 24, 1), ("R", device + 24, 2), ("R", device + 32, 0)]
    ack = ("W", device + 56, 1)
    payload = bytes(range(128))
    events.append(("W", device + 40, 5))
    for i in range(0, 128, 8):
        word = int.from_bytes(payload[i:i + 8], "little")
        events.extend([("R", publication._DATA + i, word), ("W", device + 256 + i, word)])
    events.extend([("W", device + 48, 2), *done, ack, ("W", device + 48, 3), *done, ack])
    start = len(events)
    medium = bytes(640) + payload + bytes(8192 - 768)
    cuts = [publication.Cut(((5, payload), None), medium, (2, 2), 3)]
    text, data = publication._controller(device, 4096, cuts)
    ensure(bool(text) and data == payload, "wrong publication source bytes")
    for block in range(64):
        events.extend([("W", device + 40, block), ("W", device + 48, 1), *done])
        for i in range(0, 128, 8):
            at = 128 * block + i
            word = int.from_bytes(medium[at:at + 8], "little")
            events.extend([("R", device + 256 + i, word), ("W", publication._BACK + at, word)])
        events.append(ack)
    events.append(("W", publication._REPORT, 1))
    ensure(publication.verify(iter(events), device, cuts) == [medium], "wrong readback")
    for index in (*range(start), start, start + 5, start + 6, -3, -2, -1):
        changed = events.copy()
        kind, addr, value = changed[index]
        changed[index] = (kind, addr, value ^ 1)
        reason = "storage device" if addr in (device + 24, device + 32) and index > 3 else "publication"
        _refuses(lambda seq=changed: publication.verify(iter(seq), device, cuts), reason)
    changed = events.copy()
    for index in (start + 5, start + 6):
        kind, addr, value = changed[index]
        changed[index] = (kind, addr, value ^ 1)
    _refuses(lambda: publication.verify(iter(changed), device, cuts), "native medium")
    _refuses(lambda: publication.verify(iter([*events, ack]), device, cuts), "surplus")
    _refuses(lambda: publication.verify(iter(events[:-1]), device, cuts), "publication effect")


def _repair_plan() -> None:
    """Challenge repair order and contents independently of the native writer."""
    initial = bytes(8192)
    desired = bytearray(initial)
    deleted = bytes([0x34]) * len(initial)
    records = []
    for slot in range(2):
        for index in (15, 16, 17, 1, 6, 7, 8):
            block = index + slot * 32
            payload = bytes([block]) * 128
            desired[block * 128:(block + 1) * 128] = payload
            records.append(bytes((ord("W"), block)) + payload)
        records.append(b"F")
    target = bytes(desired)

    def check(stream: list[bytes]) -> list[publication.Cut]:
        return publication.repair_plan(initial, target, deleted, b"".join(stream) + deleted)

    cuts = check(records)
    ensure(len(cuts) == 16 and cuts[0].medium[15 * 128:16 * 128] == bytes([15]) * 128 and
           cuts[7].medium[4096:] == initial[4096:] and cuts[-1].medium == target, "wrong repair readback")
    for index, record in enumerate(records):
        changed = records.copy()
        changed[index] = record[:-1] + bytes([record[-1] ^ 1])
        _refuses(lambda edited=changed: check(edited), "repair flush" if record == b"F" else "repair write")
        _refuses(lambda i=index: check(records[:i] + records[i + 1:]), "repair")
    for start in (0, 8):
        early = records.copy()
        early[start], early[start + 3] = early[start + 3], early[start]
        _refuses(lambda reordered=early: check(reordered), "repair write")
    _refuses(lambda: check([*records, b"F"]), "successor deletion")
    _refuses(lambda: publication.home_only(initial), "before journal reuse")


def _target_repair() -> None:
    """Generate device effects independently for every subset of two successful reads."""
    device, back = 0x40000000, 0x80634000
    completed = [("R", device + 24, 2), ("R", device + 32, 0), ("W", device + 56, 1)]
    initial = (b"s" * 4096, b"u" * 4096)
    image_bytes = bytearray(b"".join(initial))
    native = []
    for slot in range(2):
        for sector in (15, 16, 17, 1, 6, 7, 8):
            block = sector + slot * 32
            payload = bytes([block]) * 128
            image_bytes[block * 128:(block + 1) * 128] = payload
            native.append(publication.Cut(((block, payload),), bytes(image_bytes), (3, 3), 3))
        native.append(publication.Cut((None,), bytes(image_bytes), (3, 3), 3))

    def exercise(lengths: tuple[int, int]) -> None:
        medium = bytearray(b"".join(initial))
        events: list[pio.Effect] = []
        starts = []
        for index, cut in enumerate(native):
            if lengths[index // 8] == 0:
                continue
            starts.append(len(events))
            op, = cut.commands
            if op is not None:
                block, data = op
                events.append(("W", device + 40, block))
                events.extend(("W", device + 256 + i, int.from_bytes(data[i:i + 8], "little"))
                              for i in range(0, 128, 8))
                medium[block * 128:(block + 1) * 128] = data
            events.extend([("W", device + 48, 3 if op is None else 2), *completed])
            for block in range(64):
                events.extend([("W", device + 40, block), ("W", device + 48, 1), *completed[:2]])
                for offset in range(0, 128, 8):
                    at = 128 * block + offset
                    value = int.from_bytes(medium[at:at + 8], "little")
                    events.extend([("R", device + 256 + offset, value), ("W", back + at, value)])
                events.append(completed[-1])

        def check(effects: list[pio.Effect], selected: tuple[int, ...] = lengths) -> bytes | None:
            results, readback = publication.target_repair(effects, device, back, native, initial, selected)
            ensure(len(results) == selected.count(39) * 8, "wrong number of repair commands")
            return readback

        ensure(check(events) == (medium if starts else None), "wrong isolated repair")
        _refuses(lambda: check([*events, completed[-1]]), "surplus")
        _refuses(lambda: check(events, (39, 38)), "population")
        if not starts:
            return
        for index in (0, 1, starts[3], starts[-1], -2):
            altered = events.copy()
            kind, addr, value = altered[index]
            altered[index] = (kind, addr, value ^ 1)
            _refuses(lambda seq=altered: check(seq), "publication")
        early = events[starts[3]:starts[4]] + events[:starts[3]] + events[starts[4]:]
        _refuses(lambda: check(early), "publication")
        _refuses(lambda: check(events[:starts[-1]]), "publication")
        if lengths.count(39) == 1:
            _refuses(lambda: check(events, lengths[::-1]), "publication")

    for lengths in ((0, 0), (0, 39), (39, 0), (39, 39)):
        exercise(lengths)


def _redo_delivery() -> None:
    """The protected reader must return every expected byte after the digest, once."""
    base = 0x80600000
    keys, rows = resident._rows(_ROOT, authenticated=True)
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, keys),)
    product = resident.Product(base, 0, 0, sections, {}, rows, "", "", redo=True)
    seen = resident.RedoObserver(product, "redo")
    seen.slot = 0
    seen.copies = [True, True]
    seen.macs = [True, True]
    seen.node_opens = [True]
    seen.opens = [True]
    seen.kind = resident._DIGEST
    seen.digest_bytes = 39
    seen.registers[10] = (0, 1)
    seen.payload = dict(enumerate(rows[1][:39]))
    seen.reply = dict(enumerate(rows[1][196:228]))
    out = base + resident._BANK + resident._SERVICES
    _refuses(lambda: seen._memory("W", (out, 1, 0, 0)), "premature")
    seen._returned()
    _refuses(lambda: seen._memory("W", (out + resident._BANK, 1, 0, 0)), "premature")
    seen.registers[10] = (0, 39)
    for index, value in enumerate(rows[1][:39]):
        _refuses(lambda: seen._visit("checkpoint_result", 1), "wrong redo")
        seen._memory("W", (out + index, 1, 0, value))
    seen._memory("W", (out, 1, 0, rows[1][0]))
    _refuses(lambda: seen._visit("checkpoint_result", 1), "wrong redo")
    seen.output.pop()
    seen.registers[10] = (0, 0)
    _refuses(lambda: seen._visit("checkpoint_result", 1), "wrong redo")
    seen.registers[10] = (0, 39)
    seen._visit("checkpoint_result", 1)
    _refuses(lambda: seen._memory("W", (out, 1, 0, 0)), "premature")
    _refuses(lambda: seen._visit("checkpoint_result", 2), "wrong redo")


def _redo_isolation() -> None:
    """Require an independent disposition and output for each client."""
    base = 0x80600000
    keys, rows = resident._rows(_ROOT, authenticated=True)
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, keys),)
    product = resident.Product(base, 0, 0, sections, {}, rows, "", "", redo=True)
    for case, failed in (("redo-user-extent", 1), ("redo-system-mac", 0)):
        seen = resident.RedoObserver(product, case)
        for slot in range(2):
            seen.slot = slot
            seen.copies = [True, True]
            seen.node_opens = []
            seen.opens = []
            seen.auth_events = []
            row = rows[2 * slot + 1]
            out = base + (slot + 1) * resident._BANK + resident._SERVICES
            _refuses(lambda obs=seen, at=out: obs._memory("W", (at, 1, 0, 0)), "premature")
            if slot == failed == 0:
                seen.macs = [False]
            else:
                seen.macs = [True, True]
                seen.node_opens = [True]
                seen.auth_events = [("checkpoint", True)] * 2 + [("root", True)]
                seen.payload = dict(enumerate(row[260:260 + storage_resident_tree.OPEN_REQUEST]))
                seen.reply = dict(enumerate(row[:39]))
                seen.registers[10] = (0, 1)
                if slot == failed:
                    _refuses(seen._opened_extent, "wrong recovered extent")
                    seen.registers[10] = (0, 0)
                    seen.payload[16] ^= 1
                    _refuses(seen._opened_extent, "wrong recovered extent")
                    seen.reply = dict(enumerate(bytes(39)))
                seen._opened_extent()
            if slot != failed:
                seen.kind = resident._DIGEST
                seen.digest_bytes = 39
                seen.payload = dict(enumerate(row[:39]))
                seen.reply = dict(enumerate(row[196:228]))
                seen._returned()
                for index, byte in enumerate(row[:39]):
                    seen._memory("W", (out + index, 1, 0, byte))
            seen.registers[10] = (0, 39 if slot == failed else 0)
            _refuses(lambda obs=seen: obs._visit("checkpoint_result", 2), "wrong redo")
            seen.registers[10] = (0, 0 if slot == failed else 39)
            expected = seen.macs.copy()
            seen.macs.clear()
            _refuses(lambda obs=seen: obs._visit("checkpoint_result", 2), "wrong redo")
            seen.macs = expected
            seen._visit("checkpoint_result", slot + 1)
            _refuses(lambda obs=seen: obs._visit("repair", 3), "premature")
            seen.registers[10] = (0, 39 if slot == failed else 0)
            _refuses(lambda obs=seen: obs._visit("done", 3), "incomplete redo return")
            seen.registers[10] = (0, 0 if slot == failed else 39)
            seen._visit("done", 3)
        seen._visit("repair", 4)
        _refuses(lambda obs=seen: obs._visit("repair", 5), "repeated")
        ensure([row["payload_bytes"] for row in seen.results] == ([39, 0] if failed else [0, 39]),
               "mixed recovery must preserve the healthy volume")


def _redo_observations(keys: bytes, rows: tuple[bytes, ...], trees: tuple[bytes, ...],
                       probe: tuple[bytes, tuple[int, int]]) -> None:
    """Keep the commit manifest distinct from the frame and the caller's output."""
    base = 0x80600000
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, keys),)
    profile = _ROOT / resident.PROFILE
    product = resident.Product(base, 0, 0, sections, {}, rows, "", "", trees, redo=True)
    cases = storage_resident_controls._redo_cases(product, profile, probe)
    ensure(set(cases) == {"redo", "redo-ciphertext", "redo-mac", "redo-manifest",
                          "redo-system-mac", "redo-user-extent"}, "wrong redo roster")
    _refuses(lambda: storage_resident_controls._redo_cases(product, profile, (probe[0], (3, 2))), "interrupted")
    _refuses(lambda: storage_resident_tree.redo_records(trees[0]), "before home")
    for name, variant in cases.items():
        for slot, tree in enumerate(variant.trees):
            seen = resident.RedoObserver(variant, name)
            seen.slot = slot
            seen.bank = base + (slot + 1) * resident._BANK
            seen.service = seen.bank + resident._SERVICES
            seen.copies = [True, True]
            frame, mac, manifest, expected = storage_resident_tree.redo_records(tree)
            key = keys[slot * 384 + 88:slot * 384 + 120]
            cp = tree[:348]
            ensure(hmac.digest(key, cp, "sha256") == tree[-4096 + 604:-4096 + 636],
                   "changed redo checkpoint lacks its own valid MAC")
            frame_failed = name in ("redo-ciphertext", "redo-mac") or (name == "redo-system-mac" and slot == 0)
            ensure((hmac.digest(key, frame, "sha256") != mac) == frame_failed,
                   "wrong frame disposition")
            if name in ("redo-system-mac", "redo-user-extent"):
                changed = bytearray(cases["redo"].trees[slot])
                if name == "redo-system-mac" and slot == 0:
                    changed[-4096 + 20 * 128 + 416] ^= 1
                elif name == "redo-user-extent" and slot == 1:
                    changed[-4096 + 28 * 128] ^= 1
                ensure(tree == changed, "wrong volume or offset in isolated redo case")
            ensure((hmac.digest(key, manifest, "sha256") == expected) == (name != "redo-manifest"),
                   "wrong manifest disposition")
            _refuses(lambda obs=seen: obs._memory("W", (obs.service, 1, 0, 0)), "premature")
            _refuses(lambda obs=seen: obs._visit("edge_open", 1), "before redo")
            for i, valid in enumerate(seen.expected_macs):
                payload, commitment = (manifest, expected) if i else (frame, mac)
                seen.input_address = (seen.bank + resident._CLIENT_STACK + 128 if i
                                      else seen.snapshot_addresses[slot] + 1152)
                seen.output_address = seen.bank + 184 if i else seen.input_address + len(payload)
                seen.payload = dict(enumerate(payload))
                seen.reply = dict(enumerate(commitment))
                seen.digest_bytes = len(payload)
                seen.registers[10] = (0, int(not valid))
                _refuses(seen._verified_checkpoint, "verdict")
                seen.registers[10] = (0, int(valid))
                seen.input_address += 1
                if not i:
                    _refuses(seen._verified_checkpoint, "snapshot")
                seen.input_address -= 1
                seen.payload[0] ^= 1
                _refuses(seen._verified_checkpoint, "record")
                seen.payload[0] ^= 1
                seen._verified_checkpoint()
            _refuses(seen._verified_checkpoint, "unexpected redo")
            _refuses(seen.finish, "incomplete")


def _native_repair_sources(binary: Path, repairs: list[publication.Cut]) -> None:
    """After each repair command, independently damage each candidate leaf in turn."""
    ensure(len(repairs) == 16, "missing repair cuts")
    for index, cut in enumerate(repairs):
        slot, step = divmod(index, 8)
        start = slot * 4096
        released = step >= 3
        ensure(cut.medium[start + 128 + 12] == int(released), "wrong journal handoff point")
        for frame, last in ((False, 15 * 128 + 319), (True, 20 * 128 + 96 + 319)):
            damaged = bytearray(cut.medium)
            damaged[start + last] ^= 1
            if frame == released:
                publication.recover(binary, bytes(damaged), (3, 3), 3)
            else:
                result = subprocess.run([binary, "replacement-recover"], cwd=binary.parent, input=bytes(damaged),
                                        capture_output=True, timeout=15, check=False)
                ensure(result.returncode == 1 and b"vos_storage_typed_reopen_device_store(" in result.stderr and
                       result.stdout == b"3 3\n" * slot, "wrong recovery source or failure site")


def _native_successor() -> None:
    """Challenge the actual two-store export, expected MAC and observed verdict."""
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        trees, _ = storage_resident_tree.publish(_ROOT, work, capture=True)
        system, user = (work / "system.bin").read_bytes(), (work / "user.bin").read_bytes()
        cuts = publication.plan((system, user), trees)
        for cut in cuts:
            publication.recover(work / "publisher", cut.medium, cut.generations, cut.reservation)
        probes = publication._probes(cuts, [cut.medium for cut in cuts])
        interrupted, published, deleted = (probes[name][0] for name in ("before-home", "published", "deleted"))
        repairs = publication.repair(work / "publisher", interrupted, published, deleted)
        ensure(len(repairs) == 16 and repairs[-1].medium == published, "incomplete repair")
        _native_repair_sources(work / "publisher", repairs)
        isolated = publication.home_only(repairs[-1].medium)
        publication.recover(work / "publisher", isolated, (3, 3), 3)
        for start in (0, 4096):
            damaged = bytearray(isolated)
            damaged[start + 15 * 128] ^= 1
            _refuses(lambda data=bytes(damaged): publication.recover(work / "publisher", data, (3, 3), 3),
                     "recovery")
        for cut in repairs:
            again = publication.repair(work / "publisher", cut.medium, published, deleted)
            ensure(again[-1].medium == published, "repair could not resume")
        # In particular, a damaged user volume must refuse before *either*
        # repair stream starts, even though both system lookups succeeded.
        for start in (0, 4096):
            for offset in (20 * 128 + 96, 20 * 128 + 416, 28 * 128):
                corrupt = bytearray(interrupted)
                corrupt[start + offset] ^= 1
                result = subprocess.run([work / "publisher", "replacement-repair"], cwd=work, input=bytes(corrupt),
                                        capture_output=True, timeout=15, check=False)
                failure = b"vos_storage_typed_read_pio(" if offset == 28 * 128 else b"reopen_pio(capture)"
                ensure(result.returncode == 1 and failure in result.stderr and result.stdout == b"",
                       "unexpected refusal site or repair output after corrupt input")
        both, reversed_copies = probes["both-deletions"][0], probes["mirrored-deletions"][0]
        publication.recover(work / "publisher", reversed_copies, (4, 4), 4)
        for start in (256, 4352):
            mid, end = start + 512, start + 1024
            ensure(both[start:mid] != both[mid:end] and
                   reversed_copies[start:end] == both[mid:end] + both[start:mid], "deletion copy order")
        profile = _ROOT / resident.PROFILE
        product = resident.Product(0x80600000, 0, 0, (), {}, (), "", "", trees, pio.device(profile, trees))
        variants = storage_resident_controls._readback_cases(product, profile, probes)
        selected = {name: verdict for name, _, verdict in variants}
        ensure(selected["partial-deletion"] == (2, 2) and selected["one-deletion"] == (0, 2) and
               selected["both-deletions"] == selected["mirrored-deletions"] == (0, 0),
               "wrong checkpoint choice during deletion")
        _refuses(lambda: storage_resident_controls._readback_cases(
            product, profile, {"missing": (probes["deleted"][0], (3, 3))}), "missing recovered replacement")
        _refuses(lambda: publication.plan((user, system), trees), "wrong native publication block")
        _refuses(lambda: publication.plan((system[:-4097], user), trees), "publication barrier")
        _refuses(lambda: publication.plan((system, user + b"F"), trees), "surplus")
        _refuses(lambda: publication.plan((system, user), trees[::-1]), "incomplete native publication")
        complete = next(cut.medium for cut in cuts if cut.generations == (3, 3))
        _refuses(lambda: publication.recover(work / "publisher", complete, (3, 3), 4), "recovery")
        damaged = bytearray(complete)
        damaged[28 * 128] ^= 1
        for data in (complete[:-1], complete + b"x", bytes(damaged), cuts[0].medium, cuts[-1].medium):
            _refuses(lambda raw=data: publication.recover(work / "publisher", raw, (3, 3), 3), "recovery")
    core, rows = resident._rows(_ROOT)
    keys = storage_resident_tree.provision(core, trees, rows)
    _redo_observations(keys, rows, trees, probes["before-home"])
    _refuses(lambda: storage_resident_tree.provision(core, trees[::-1], rows), "checkpoint")
    _refuses(lambda: storage_resident_tree.provision(core, trees[:1], rows), "both domain trees")
    for slot, tree in enumerate(trees):
        for offset, reason in ((184, "checkpoint"), (storage_resident_tree.CHECKPOINT + 128, "root block")):
            damaged = bytearray(tree)
            damaged[offset] ^= 1
            changed = list(trees)
            changed[slot] = bytes(damaged)
            _refuses(lambda blocks=tuple(changed): storage_resident_tree.provision(core, blocks, rows), reason)
        base = 0x80600000
        sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, keys),)
        seen = resident.PairedObserver(resident.Product(base, 0, 0, sections, {}, rows, "", "", trees))
        seen.slot = slot
        seen.digest_bytes = storage_resident_tree.CHECKPOINT
        seen.payload = dict(enumerate(tree[:seen.digest_bytes]))
        seen.reply = dict(enumerate(rows[slot * 2 + 1][164:196]))
        seen.registers[10] = (0, 1)
        seen._verified_checkpoint()
        seen.payload[184] ^= 1
        _refuses(seen._verified_checkpoint, "verdict")
        seen.registers[10] = (0, 0)
        seen._verified_checkpoint()
        ensure(seen.auth_events == [("checkpoint", True), ("checkpoint", False)], "checkpoint observations")
        seen.reply[0] ^= 1
        _refuses(seen._verified_checkpoint, "expected MAC")
        seen.reply.clear()
        _refuses(seen._verified_checkpoint, "missing checkpoint bytes")
        block = storage_resident_tree.BLOCK
        cp = storage_resident_tree.CHECKPOINT
        request = storage_resident_tree.node_request(tree)
        volume = tree[-storage_resident_tree.VOLUME:]
        ensure(request[:16] == tree[cp - 16:cp] and request[16:16 + block] == volume[1920:1920 + block] and
               request[-48:-40] == b"VOSTNAD1" and request[-40:-24] == tree[16:32],
               "node request does not bind the actual checkpoint tag, ciphertext and domain")
        _refuses(lambda truncated=tree[:-1]: storage_resident_tree.node_request(truncated), "incomplete native")
        bad_root = tree[:40] + bytes(8) + tree[48:]
        _refuses(lambda changed_root=bad_root: storage_resident_tree.node_request(changed_root), "leaf coordinates")
        seen.auth_events.clear()
        seen.payload = dict(enumerate(request))
        seen.payload[16] ^= 1
        seen.reply = dict(enumerate(bytes(block)))
        _refuses(seen._opened_node, "checkpoint")
        seen.auth_events.append(("checkpoint", True))
        seen.reply[block - 1] = 1
        _refuses(seen._opened_node, "output")
        seen.reply[block - 1] = 0
        seen._opened_node()
        seen.auth_events.append(("checkpoint", True))
        seen.reply = dict(enumerate(tree[cp:cp + block]))
        seen.registers[10] = (0, 1)
        _refuses(seen._opened_node, "request")
        seen.payload[16] ^= 1
        seen._opened_node()
        ensure(seen.node_opens == [False, True], "root open verdicts")
        _refuses(seen._opened_node, "request")


def _sweep() -> None:
    core, rows = resident._rows(_ROOT)
    base = 0x80600000
    regions = resident._swept_regions(base)

    def observer(*, omit: bool = False) -> resident.SweepObserver:
        sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),
                    *(image.FixedSection(f".writable.{i}", address, bytes(size), writable=True)
                      for i, (address, size) in enumerate(regions) if not omit or i != len(regions) - 1))
        product = resident.Product(base, 0, 0, sections, {}, rows, "", "")
        return resident.SweepObserver(product, _ROOT)

    _refuses(lambda: observer(omit=True), "writable storage inventory")
    start = regions[0][0]
    retired = resident._service(1) + 120
    group: list[tuple[str, tuple[int, ...]]] = [
        ("R", (start, 8, 1, retired)), ("W", (start, 8, 0, retired)), ("R", (start + 8, 8, 1, base)),
        *(("R", (start + i * 8, 8, 0, 0)) for i in range(2, 8)),
    ]

    def scan(effects: list[tuple[str, tuple[int, ...]]], result: int = 2) -> resident.SweepObserver:
        seen = observer()
        seen.group = effects.copy()
        seen._group("scan_0", (11, 0, result))
        return seen

    seen = scan(group)
    ensure(seen.scanned == 64 and seen.stale == {start: retired}, "interior grant clear")
    _refuses(lambda: scan(group[:1] + group[2:]), "survived or changed data")
    _refuses(lambda: scan([group[0], ("W", (start, 8, 0, retired ^ 1)), *group[2:]]),
             "survived or changed data")
    _refuses(lambda: scan(group[:-1]), "missing resident scan")
    _refuses(lambda: scan(group, 0), "surviving tags")


def _replacement() -> None:
    """Mutate each authority, receipt, grant change, completion argument and reply boundary."""
    core, rows = resident._rows(_ROOT, authenticated=True)
    base = 0x80600000
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),)
    seen = resident.PairedObserver(resident.Product(base, 0, 0, sections, {}, rows, "", ""))
    seen.bounds = (0x9000, 0x9060)
    owner = (1, 0x3000)
    dest = (1, seen.bounds[1])
    handles = [(1, 0x4000), (1, 0x4100)]
    receipts = [(1, 0x8000), (1, 0x8100)]
    for row in rows[1::2]:
        domain = int.from_bytes(row[116:124], "big")
        seen.after_replace.clear()
        for holder, caller, now, receipt, writes in (
            (0, domain, 3, 0, 10), (1, domain ^ 1, 4, 1, 10), (1, domain, 4, 0, 10),
            (0, domain, 4, 1, 10), (0, domain, 4, 0, 10), (1, domain, 4, 1, 10),
            (0, domain, 5, 0, 49),
        ):
            if len(seen.after_replace) == 4:
                seen.after_replace.append(("vos_resident_grants", (owner, (0, 2)), 10))
            if now == 5:
                seen.after_replace.append(("vos_resident_grants", (owner, (0, 3)), 48))
            mode = 1 if holder or now == 3 else 2
            args = (owner, handles[holder], (0, caller), (0, 1), (0, now), (0, mode), receipts[receipt], dest)
            seen.after_replace.append(("vos_resident_complete", args, writes))
        seen._check_replacement(domain)
        baseline = seen.after_replace.copy()
        for index in (1, 6):
            seen.after_replace = baseline.copy()
            name, args, writes = baseline[1]
            alias = (*args[:index], baseline[0][1][index], *args[index + 1:])
            seen.after_replace[1] = (name, alias, writes)
            _refuses(lambda d=domain: seen._check_replacement(d), "wrong replacement grants")
        for i, (name, args, writes) in enumerate(baseline):
            seen.after_replace = baseline[:i] + baseline[i + 1:]
            _refuses(lambda d=domain: seen._check_replacement(d), "incomplete replacement")
            seen.after_replace = baseline.copy()
            seen.after_replace[i] = (name, args, writes + 1)
            _refuses(lambda d=domain: seen._check_replacement(d), "replacement")
            for j, (tag, value) in enumerate(args):
                changed = (*args[:j], (tag, value ^ 1), *args[j + 1:])
                seen.after_replace[i] = (name, changed, writes)
                _refuses(lambda d=domain: seen._check_replacement(d), "replacement")


def _compare_reuse() -> None:
    held = {"scanned_bytes": 1000, "cleared_tags": 8, "zeroed_bytes": 0, "reused_services": []}
    skipped, = (size for offset, size, _, _ in resident._grants(True) if offset == 0)
    fresh = {"scanned_bytes": 1000 + skipped, "cleared_tags": 10, "zeroed_bytes": 16384,
             "reused_services": [resident._service(i) for i in range(2)]}
    shared = {"owner_source_sha256": "a", "device_profile_sha256": "b", "windows": [{"slot": i} for i in range(2)],
              "device_blocks": [2, 3], "live_digests": 2}
    delayed = {**shared, "case": "delayed", "htif_exit": 92, "sweep": held}
    complete = {**shared, "case": "clean", "htif_exit": 0, "sweep": fresh}
    compare = storage_resident_controls._compare_reuse
    compare([delayed, complete])
    for key, value in (("windows", []), ("device_blocks", [3, 2]), ("device_profile_sha256", "c"),
                       ("owner_source_sha256", "b"), ("live_digests", 1), ("htif_exit", 0)):
        _refuses(lambda k=key, v=value: compare([{**delayed, k: v}, complete]), "before reclamation")
    for key, value in (("zeroed_bytes", 8), ("reused_services", [resident._service(0)]),
                       ("scanned_bytes", 1064), ("cleared_tags", 9)):
        _refuses(lambda k=key, v=value: compare([{**delayed, "sweep": {**held, k: v}}, complete]), "sweep difference")


def cases() -> list[Case]:
    return [Case("resident_import_linkage", _imports), Case("resident_window_attribution", _windows),
            Case("resident_extent_open", _extent_open),
            Case("resident_device_snapshot", _device),
            Case("resident_publication_trace", _publication_trace),
            Case("resident_publication_readback", _publication),
            Case("resident_cold_repair_plan", _repair_plan),
            Case("resident_target_repair", _target_repair),
            Case("resident_device_grants", _device_grants),
            Case("resident_checkpoint_selection", _checkpoint_selection),
            Case("resident_checkpoint_lengths", _checkpoint_lengths),
            Case("resident_redo_delivery", _redo_delivery),
            Case("resident_redo_isolation", _redo_isolation),
            Case("resident_replacement_requests", _replacement),
            Case("resident_retired_store_coverage", _writers), Case("resident_paired_sources", _paired_sources),
            Case("resident_native_successor", _native_successor, lane="guest"),
            Case("resident_reclamation_coverage", _sweep), Case("paired_authenticated_retirement", _compare_reuse)]
