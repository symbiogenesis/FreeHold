# SPDX-License-Identifier: Apache-2.0
"""Bounded [copy certificate transport](../admission/README.md#signed-copy-certificate-replay).

The installation comes from a separate checked reconstruction. No word,
authority, trip policy or installed address is accepted from the sender.
"""

from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Final

from vos import (
    composer,
    copy_notification,
    copy_service,
    ring,
    tal_copy_batch,
    tal_copy_flow,
    tal_copy_origins,
    tal_copy_schedule,
    tal_copy_window,
)
from vos import tal_copy_certificate as cert
from vos import tal_copy_cost as cost
from vos.receipts import digest, digest_bytes, file_digests

if TYPE_CHECKING:
    from pathlib import Path

    from vos import tal_copy_stack

MAX_BYTES: Final = 65536
_BLOCKS: Final = 1024
_LOOPS: Final = 64
_MAGIC: Final = b"FH-COPY\x03"
_KINDS: Final = ("next", "branch", "jump", "call", "return", "guard")
_ARITY: Final = (1, 2, 1, 2, 0, 0)
_DECODER: Final = "canonical-rv64-copy-v1"
_PROFILE: Final = "copy-frames-instructions-and-payload-v15"
_DEVICE = ("interfaces/device-registers.json", "interfaces/device-registers.schema.json",
           "model/config/verifiedos.json")


def _hash(value: object) -> str:
    return digest_bytes(composer.canonical_bytes(value))


@dataclass(frozen=True)
class Installation:
    text: bytes
    base: int
    entries: tuple[tuple[str, int], ...]
    obligations: tuple[tuple[str, int], ...]
    stack_limit: int
    layout: str
    initializer: str
    tables: str
    wiring: str
    decoder: str
    profile: str

    def binding(self) -> dict[str, str]:
        return {
            "code": digest_bytes(self.text), "layout": _hash([self.base, len(self.text), self.layout]),
            "entries": _hash(self.entries), "initializer": self.initializer, "tables": self.tables,
            "wiring": _hash([self.wiring, self.stack_limit]), "decoder": self.decoder,
            "profile": _hash([self.profile, self.obligations]),
        }

    def prefix(self) -> bytes:
        return _MAGIC + b"".join(bytes.fromhex(value) for value in self.binding().values())


def installation(root: Path, record: dict[str, Any]) -> Installation:
    """Take only the local [checked export](roster_rebuild.py#export_copy) as input."""
    return _inputs(root, record)[0]


def _inputs(root: Path, record: dict[str, Any]) -> tuple[Installation, copy_service.Config, tuple[int, int, int]]:
    regions = record["regions"]
    service = regions[".text.copy-service"]
    text = bytes.fromhex(record["text_hex"])
    entries = record["entries"]
    wiring = record["wiring"]
    stacks = [g["bytes"] for g in wiring["grants"] if g["role"] == "service_stack"]
    if (len(stacks) != 1 or record["member_rodata"] or record["member_initializer"]["bytes"]
            or not 0 < len(text) <= 16384 or len(text) != service["bytes"]
            or digest_bytes(text) != service["sha256"] or entries["_start"] != service["address"]):
        raise ValueError("expected a code-only installed service with a single stack")
    declaration = record["source_record"]["sources"][ring.DECLARATION]
    if digest(root / ring.DECLARATION) != declaration:
        raise ValueError("installed copy declaration changed")
    config = copy_service.configuration(root)
    if digest(root / ring.DECLARATION) != declaration:
        raise ValueError("copy declaration changed while binding")
    devices = file_digests(root, _DEVICE)
    interrupt_file = copy_notification.layout(root)
    if devices != file_digests(root, _DEVICE):
        raise ValueError("interrupt-file declaration changed while binding")
    reader = file_digests(root, ("tools/vos/tal_copy_certificate.py", "tools/vos/tal_copy_cost.py",
                                 "tools/vos/tal_copy_wire.py", "tools/vos/copy_returns.py",
                                 "tools/vos/tal_copy_flow.py", "tools/vos/copy_authority.py",
                                 "tools/vos/tal_copy_origins.py", "tools/vos/copy_envelope.py",
                                 "tools/vos/tal_copy_induction.py", "tools/vos/tal_copy_stack.py",
                                 "tools/vos/tal_copy_window.py", "tools/vos/tal_copy_schedule.py",
                                 "tools/vos/copy_service.py", "tools/vos/copy_notification.py",
                                 "tools/vos/device_registers.py", "tools/vos/tal_copy_batch.py",
                                 "tools/vos/composition_copy_activation.py", "tools/vos/copy_activation.py"))
    home = Installation(
        text, service["address"], tuple(sorted(entries.items())), tuple(cost.premises(config).items()), stacks[0],
        _hash([record["payload_sha256"], record["image_sha256"], regions]),
        _hash([record["member_initializer"], regions[".copy.data"]["sha256"]]),
        _hash([record["capture_tables"], record["current_tables"], declaration, devices, interrupt_file]),
        _hash(wiring), _hash([_DECODER, digest(root / "tools/vos/tal_copy_decode.py")]),
        _hash([_PROFILE, record["profile_sha256"], reader]),
    )
    return home, config, interrupt_file


def _number(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError("copy certificate expects unsigned 64-bit numerals")
    result = bytearray()
    while value >= 128:
        result.append(128 | (value & 127))
        value >>= 7
    result.append(value)
    return bytes(result)


def encode(home: Installation, proof: cert.Certificate, plan: cost.Plan) -> bytes:
    """Use register masks and word positions relative to the independently bound base."""
    if (proof.base != home.base or proof.entries != home.entries or proof.text_sha256 != digest_bytes(home.text)
            or len(proof.blocks) > _BLOCKS or len(plan.loops) > _LOOPS or len(plan.order) > _BLOCKS):
        raise ValueError("copy proof binding or table size differs")
    out = bytearray(home.prefix())

    def position(pc: int) -> bytes:
        if pc % 4 or not home.base <= pc < home.base + len(home.text):
            raise ValueError("copy certificate position outside installed text")
        return _number((pc - home.base) // 4)

    out.extend(_number(len(proof.blocks)))
    cursor = home.base
    for block in proof.blocks:
        tag = _KINDS.index(block.kind)
        if (cursor != block.start or block.end <= cursor or block.end % 4
                or len(block.targets) != _ARITY[tag]):
            raise ValueError("invalid copy block extent or arity")
        out.extend(_number((block.end - cursor) // 4))
        for registers in (block.incoming, block.outgoing):
            if any(type(r) is not int or not 0 <= r < 32 for r in registers):
                raise ValueError("invalid register number")
            out.extend(_number(sum(1 << r for r in registers)))
        out.append(tag)
        for target in block.targets:
            out.extend(position(target))
        cursor = block.end
    out.extend(_number(len(plan.loops)))
    for loop in plan.loops:
        out.extend(position(loop.header))
        out.extend(position(loop.latch))
        out.extend(_number(loop.visits))
    out.extend(_number(len(plan.order)))
    for pc in plan.order:
        out.extend(position(pc))
    if len(out) > MAX_BYTES:
        raise ValueError("copy certificate exceeds byte limit")
    return bytes(out)


def produce(home: Installation) -> bytes:
    from vos import tal_copy_checker

    proof = tal_copy_checker.produce(home.text, home.base, dict(home.entries))
    plan = cost.propose(proof, tuple(n for _, n in home.obligations))
    return encode(home, proof, plan)


@dataclass
class _Reader:
    data: bytes
    offset: int

    def byte(self) -> int:
        if self.offset >= len(self.data):
            raise ValueError("truncated copy certificate")
        self.offset += 1
        return self.data[self.offset - 1]

    def number(self, limit: int) -> int:
        value = 0
        for shift in range(0, 64, 7):
            part = self.byte()
            value |= (part & 127) << shift
            if part < 128:
                if shift and not part:
                    raise ValueError("non-minimal copy numeral")
                if value > limit:
                    raise ValueError("copy numeral exceeds limit")
                return value
        raise ValueError("unterminated or overflowing copy numeral")

    def count(self, limit: int, minimum: int) -> range:
        size = self.number(limit)
        if size * minimum > len(self.data) - self.offset:
            raise ValueError("truncated copy table")
        return range(size)

    def mask(self) -> frozenset[int]:
        bits = self.number((1 << 32) - 1)
        return frozenset(i for i in range(32) if bits & (1 << i))


def decode(home: Installation, data: bytes) -> tuple[cert.Certificate, cost.Plan]:
    """Parse a single canonical derivation, prior to checking its semantic claims."""
    proof, plan, reader = _tables(home, data)
    if reader.offset != len(data):
        raise ValueError("trailing copy certificate bytes")
    return proof, plan


def _tables(home: Installation, data: bytes) -> tuple[cert.Certificate, cost.Plan, _Reader]:
    if len(data) > MAX_BYTES:
        raise ValueError("copy certificate exceeds byte limit")
    prefix = home.prefix()
    if not data.startswith(prefix):
        raise ValueError("copy certificate version or installation binding differs")
    reader = _Reader(data, len(prefix))
    words = len(home.text) // 4

    def address() -> int:
        return home.base + 4 * reader.number(words - 1)

    cursor = home.base
    blocks = []
    for _ in reader.count(min(words, _BLOCKS), 4):
        end = cursor + reader.number(words) * 4
        if end == cursor or end > home.base + len(home.text):
            raise ValueError("invalid copy block length")
        incoming, outgoing = reader.mask(), reader.mask()
        tag = reader.byte()
        if tag >= len(_KINDS):
            raise ValueError("unknown copy block kind")
        targets = tuple(address() for _ in range(_ARITY[tag]))
        blocks.append(cert.Block(cursor, end, incoming, outgoing, _KINDS[tag], targets))
        cursor = end
    loops = tuple(cost.Loop(address(), address(), reader.number((1 << 64) - 1))
                  for _ in reader.count(min(len(blocks), _LOOPS), 3))
    order = tuple(address() for _ in reader.count(len(blocks), 1))
    return (cert.Certificate(home.base, digest_bytes(home.text), home.entries, tuple(blocks)),
            cost.Plan(loops, order), reader)


def check(home: Installation, data: bytes) -> dict[str, Any]:
    """Check only the transport, block and cost obligations, including small fixtures."""
    proof, plan = decode(home, data)
    return _checked(home, proof, plan, data)[0]


def _checked(home: Installation, proof: cert.Certificate, plan: cost.Plan,
             data: bytes, *, write_stack: tal_copy_stack.Write | None = None,
             read_stack: tal_copy_stack.Read | None = None) -> tuple[dict[str, Any], cost.Checked]:
    visits = tuple(n for _, n in home.obligations)
    checked = cost.check(home.text, home.base, dict(home.entries), proof, plan, visits, home.stack_limit,
                         write_stack=write_stack, read_stack=read_stack)
    costs = checked.bounds
    return {
        "schema_version": 1, "scope": "installed development copy block and conditional cost certificate",
        "production_admission": False, "tal_metatheory_proved": False, "qualified_wcet": False,
        "decoder": _DECODER, "profile": _PROFILE, "binding": home.binding(),
        "certificate_sha256": digest_bytes(data), "certificate_bytes": len(data),
        "blocks": len(proof.blocks), "edges": sum(len(b.targets) for b in proof.blocks),
        "routines_and_entries": len(costs), "stack_grant_bytes": home.stack_limit,
        "entry_bounds": {name: asdict(costs[pc]) for name, pc in home.entries},
        "loops": [{"routine": name, "header": loop.header, "latch": loop.latch,
                   "header_visit_limit": checked.header_visits[loop.header],
                   "conditional_header_visits": n or None,
                   "evidence": "R-05-107 pending" if n else "decoded counter"}
                  for (name, n), loop in zip(home.obligations, plan.loops, strict=True)],
    }, checked


def replay(root: Path, record: dict[str, Any], source: Path | None) -> dict[str, Any]:
    """Emit and self-check, or replay a separate bounded binary certificate."""
    home, config, interrupt_file = _inputs(root, record)
    if source is None:
        raw = produce(home)
    else:
        with source.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    proof, plan, reader = _tables(home, raw)
    offset = reader.offset
    emitted = bytearray()

    def write(changes: tuple[int, ...]) -> None:
        emitted.extend(_number(len(changes)))
        for change in changes:
            emitted.extend(_number(change))
        if offset + len(emitted) > MAX_BYTES:
            raise ValueError("copy certificate exceeds byte limit")

    def read_stack(limit: int) -> tuple[int, ...]:
        return tuple(reader.number(4 * (31 + home.stack_limit) + 2) for _ in reader.count(limit, 1))

    result, checked = _checked(home, proof, plan, raw, write_stack=write if source is None else None,
                               read_stack=read_stack if source is not None else None)
    stacks = {key: value["stack_bytes"] for key, value in result["entry_bounds"].items() if key != "_start"}
    if stacks != record["stack_bounds_bytes"] or checked.aliases is None:
        raise ValueError("certificate disagrees with the installed per-entry stack analysis")
    stack_size = reader.offset + len(emitted) - offset

    def read(limit: int) -> tuple[int, ...]:
        return tuple(reader.number(2 * (31 + home.stack_limit) + 1) for _ in reader.count(limit, 1))

    origins, induction = tal_copy_origins.check(checked, proof, plan, config,
                                               write=write if source is None else None,
                                               read=read if source is not None else None)
    if reader.offset != len(raw):
        raise ValueError("trailing copy argument bytes")
    raw += emitted
    result.update(certificate_bytes=len(raw), certificate_sha256=digest_bytes(raw),
                  stack_aliases=asdict(checked.aliases), stack_alias_bytes=stack_size,
                  argument_bytes=len(raw) - offset - stack_size)
    expected = record["installed_copy_structure"]["entries"]
    if origins.keys() != expected.keys() or any(
            row["sites"] != expected[name]["reachable_instructions"] for name, row in origins.items()):
        raise ValueError("copy argument coverage differs from the installed instruction inventory")
    tal_copy_window.interrupts(checked.code, proof, interrupt_file[2])
    result["adapter_limits"] = {"batch": config.batch, "generation": config.generation,
                                "interrupt_identities": interrupt_file[2]}
    result["argument_origins"] = origins
    result["staging_induction"] = asdict(induction)
    result["payload_flow"], machine = tal_copy_flow.installed(record, config, result["entry_bounds"], checked.code)
    trial = tal_copy_schedule.Trial(machine, dict(home.entries), result["entry_bounds"], config)
    result["synthetic_sc_schedules"] = tal_copy_schedule.schedules(trial)
    result["synthetic_partial_windows"] = tal_copy_schedule.partial_windows(trial)
    result["synthetic_batch_schedules"] = tal_copy_batch.compare(trial, interrupt_file)
    result["synthetic_restart_cuts"], result["synthetic_take_cuts"] = tal_copy_schedule.restarts(trial)
    if source is None:
        result["certificate_hex"] = raw.hex()
    return result
