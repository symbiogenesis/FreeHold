# SPDX-License-Identifier: Apache-2.0
"""Linux controls comparing two host engines on the same finite module bytes."""

import json
import struct
import subprocess
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from types import ModuleType
from typing import Protocol, TypedDict, Unpack

from vos import compiler_component as cc
from vos import receipts, wasm_fixture
from vos.jsonutil import unique_object


class Runtime(Protocol):
    api: ModuleType
    engine: object

    def store(self) -> object: ...
    def run(self, data: bytes, ids: tuple[str, ...] | None = None, *, fuel: int = ...) -> str: ...


def _node(root: Path, script: str, *args: str, code: int = 0) -> str:
    result = subprocess.run(
        ["sh", str(root / "tools/wasm-oracle/node.sh"), str(root / script), *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode != code:
        raise ValueError(f"unexpected Node exit {result.returncode}: {result.stderr[-500:]}")
    return result.stdout.strip()


class _Binding(TypedDict, total=False):
    epoch: int
    initialized: int
    writable: bool
    current: object


@dataclass(frozen=True)
class _Witness:
    digest: str
    dst: int = 8
    src: int = 0
    length: int = 4
    epoch: int = 1


def _object_controls(runtime: Runtime) -> list[list[str]]:
    """Rebuild the start instruction independently, then observe the entire imported page."""
    api = runtime.api
    store = runtime.store()
    limits = api.MemoryType(api.Limits(1, 1))
    memory = api.Memory(store, limits)
    before = bytes([1, 2, 3, 4]) + b"\xff" * (65536 - 4)
    memory.write(store, before)
    observations: list[list[str]] = []

    def module(dst: int, src: int = 0, length: int = 4) -> bytes:
        return bytes(api.wat2wasm(f'''(module (import "h" "m" (memory 1 1))
            (func (memory.copy (i32.const {dst}) (i32.const {src}) (i32.const {length})))
            (start 0))'''))

    def start(candidate: bytes, claim: _Witness | None, *, current: object = memory,
              epoch: int = 1, initialized: int = 4, writable: bool = True) -> str:
        if claim is None:
            return "missing"
        if claim.digest != receipts.digest_bytes(candidate):
            return "identity"
        dst, src, length = claim.dst, claim.src, claim.length
        if any(type(v) is not int or not 0 <= v < 64 for v in (dst, src, length)):
            return "operand"
        if candidate != module(dst, src, length):
            return "instruction"
        if current is not memory or claim.epoch != epoch:
            return "binding"
        if src + length > 8 or dst < 8 or dst + length > 16:
            return "allocation"
        if dst + length > 12:
            return "field"
        if src + length > initialized:
            return "initialization"
        if not writable:
            return "permission"
        api.Instance(store, api.Module(runtime.engine, candidate), [current])
        return "copied"

    def observe(outcome: str, candidate: bytes, page: bytes, expected: bytes) -> None:
        if page != expected:
            raise ValueError(f"unexpected memory after {outcome}")
        observations.append([outcome, receipts.digest_bytes(candidate), receipts.digest_bytes(page)])

    def refuse(reason: str, candidate: bytes, claim: _Witness | None, **binding: Unpack[_Binding]) -> None:
        api.Module.validate(runtime.engine, candidate)
        if start(candidate, claim, **binding) != reason:
            raise ValueError(f"wrong refusal for {reason}")
        observe(reason, candidate, memory.read(store), before)

    good = module(8)
    witness = _Witness(receipts.digest_bytes(good))
    refuse("missing", good, None)
    refuse("operand", good, replace(witness, length=260))
    refuse("binding", good, witness, epoch=2)
    other = runtime.store()
    refuse("binding", good, witness, current=api.Memory(other, limits))
    refuse("initialization", good, witness, initialized=3)
    refuse("permission", good, witness, writable=False)
    for dst, reason in ((9, "field"), (13, "allocation")):
        changed = module(dst)
        refuse("identity", changed, witness)
        refreshed = replace(witness, digest=receipts.digest_bytes(changed))
        refuse("instruction", changed, refreshed)
        refuse(reason, changed, replace(refreshed, dst=dst))
        scratch_store = runtime.store()
        scratch = api.Memory(scratch_store, limits)
        scratch.write(scratch_store, before)
        api.Instance(scratch_store, api.Module(runtime.engine, changed), [scratch])
        observe("scratch", changed, scratch.read(scratch_store), before[:dst] + before[:4] + before[dst + 4:])
    if start(good, witness) != "copied":
        raise ValueError("valid start refused")
    observe("copied", good, memory.read(store), before[:8] + before[:4] + before[12:])
    return observations


def _session_controls(runtime: Runtime, root: Path, path: Path) -> dict[str, object]:
    """Run identical guest bytes twice per engine with fresh imported pages."""
    api = runtime.api
    binary = wasm_fixture.SESSION_MODULE
    api.Module.validate(runtime.engine, binary)
    module = api.Module(runtime.engine, binary)

    def run(seed: int, steps: tuple[int, ...]) -> list[dict[str, object]]:
        store = runtime.store()
        memory = api.Memory(store, api.MemoryType(api.Limits(1, 1)))
        memory.write(store, struct.pack("b", seed))
        imports: list[list[object]] = []

        def record(caller: object, value: int) -> None:
            imports.append([value, receipts.digest_bytes(memory.read(caller))])

        callback = api.Func(store, api.FuncType([api.ValType.i32()], []), record, access_caller=True)
        events: list[dict[str, object]] = []
        instance = None
        for delta in (None, *steps):
            imports.clear()
            try:
                if instance is None:
                    instance = api.Instance(store, module, [memory, callback])
                    outcome = "ready"
                else:
                    outcome = instance.exports(store)["step"](store, delta)
            except api.Trap as error:
                if error.trap_code != api.TrapCode.UNREACHABLE:
                    raise
                outcome = "unreachable"
            events.append({"imports": imports.copy(), "outcome": outcome,
                           "page_sha256": receipts.digest_bytes(memory.read(store))})
            if outcome == "unreachable":
                break
        return events

    inputs = wasm_fixture.SESSION_RUNS
    observed = {"module_sha256": receipts.digest_bytes(binary), "runs": [run(*args) for args in inputs]}
    wasm_fixture.check_session(observed, "Wasmtime")
    path.write_bytes(binary)
    node = _node(root, "tools/wasm-oracle/run_session.mjs", str(path), json.dumps(inputs))
    wasm_fixture.check_session(json.loads(node, object_pairs_hook=unique_object), "Node")
    return observed


def controls(runtime: Runtime, root: Path) -> dict[str, object]:
    api = runtime.api

    def fixture(result: int, *, body: str = "", oom: int = 0, pages: int = 1, cells: bytes = b"") -> bytes:
        data = "".join(f"\\{v:02x}" for v in cells)
        return bytes(api.wat2wasm(f'''(module
            (func (export "main_function") {body})
            (memory (export "memory") {pages})
            (global (export "out_of_mem") i32 (i32.const {oom}))
            (global (export "result") i32 (i32.const {result}))
            (data (i32.const 4) "{data}"))'''))

    names = ("first", "second")
    with tempfile.TemporaryDirectory(prefix="wasm-oracle-") as directory:
        path = Path(directory) / "fixture.wasm"
        population = path.with_suffix(".json")
        population.write_text(json.dumps(names), encoding="utf-8")
        for raw, expected in ((1, "false"), (3, "true")):
            binary = fixture(raw)
            path.write_bytes(binary)
            node = _node(root, "tools/wasm-oracle/run_demo.mjs", str(path), code=int(raw == 1))
            if runtime.run(binary) != expected or node != expected:
                raise ValueError(f"scalar oracle disagrees on {expected}")
            binary = fixture(4, cells=struct.pack("<6I", 0, 3, 16, 0, raw, 1))
            path.write_bytes(binary)
            node = _node(root, "tools/wasm-oracle/run_vector.mjs", str(path), str(population))
            answer = cc.decode(runtime.run(binary, names), names)
            cc.compare(answer, cc.decode(node, names))
            if answer.values != (True, raw == 3):
                raise ValueError("unexpected vector result")
        session = _session_controls(runtime, root, path)

    refused = []
    for label, invalid, ids in (
        ("malformed", b"\0asm", None),
        ("text", b"(module)", None),
        ("trap", fixture(3, body="unreachable"), None),
        ("fuel", fixture(3, body="(loop br 0)"), None),
        ("memory", fixture(3, pages=8193), None),
        ("allocation", fixture(3, oom=1), None),
        ("scalar", fixture(5), None),
        ("cycle", fixture(4, cells=struct.pack("<III", 0, 3, 4)), names),
        ("element", fixture(4, cells=struct.pack("<III", 0, 2, 1)), names),
        ("truncated", fixture(1), names),
        ("bounds", fixture(65528), names),
        ("alignment", fixture(6), names),
    ):
        try:
            runtime.run(invalid, ids, fuel=1000)
        except (ValueError, api.Trap, api.WasmtimeError):
            refused.append(label)
            continue
        raise ValueError(f"Wasmtime accepted the {label} control")

    node_page = _node(root, "components/wasm-host/test/object_access.mjs", "--transcript")
    transcript = _object_controls(runtime)
    if transcript != json.loads(node_page, object_pairs_hook=unique_object):
        raise ValueError("imported-memory decisions, module bytes or page bytes differ")
    return {"passed": True, "refused": refused, "imported_memory": transcript, "session": session}
