#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run a CertiRocq scalar or complete Boolean vector with the optional Wasmtime wheel."""

import argparse
import importlib
import importlib.metadata
import importlib.util
import json
import platform
import sys
import tomllib
from pathlib import Path
from types import ModuleType

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vos import pyversion, receipts, wasm_oracle
from vos.jsonutil import unique_object

ROOT = Path(__file__).resolve().parents[2]

# Digests of the uncompressed Python and native modules in the reviewed manylinux wheels.
_BINDINGS = {
    "aarch64": "2e3c1b9d692aaaa70e6afeed3c295da6c37f1167ed1be83f15b1a1baf4b40871",
    "x86_64": "f5717c895f96cd3c504189dde54a6655825c102dc859114d1568e18aef25d0b8",
}
_MIB = 1 << 20
_MEMORY = 512 * _MIB
_FUEL = 1_000_000_000
_STACK = 2 * _MIB


def identity() -> dict[str, str]:
    pyversion.require_supported(ROOT)
    machine = platform.machine()
    if sys.platform != "linux" or machine not in _BINDINGS:
        raise ValueError("the Wasmtime trial requires Linux aarch64 or x86_64")
    lock = ROOT / "tools/uv.lock"
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    (release,) = (p for p in packages if p["name"] == "wasmtime")
    (wheel,) = (w for w in release["wheels"] if "manylinux" in w["url"]
                and w["url"].endswith(f"_{machine}.whl"))
    spec = importlib.util.find_spec("wasmtime")
    if spec is None or spec.origin is None or importlib.metadata.version("wasmtime") != release["version"]:
        raise ValueError("install the locked optional wasm group")
    package = Path(spec.origin).parent
    digest = wasm_oracle.binding_digest(package)
    if Path(spec.origin) != package / "__init__.py" or digest != _BINDINGS[machine]:
        raise ValueError("installed Wasmtime binding or library differs from the reviewed wheel")
    return {"machine": machine, "release": release["version"], "wheel": wheel["hash"],
            "binding_sha256": digest, "package": str(package), "lock_sha256": receipts.digest(lock),
            "python": sys.executable, "python_sha256": receipts.digest(Path(sys.executable))}


def bounded_file(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError(f"expected regular file: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"input exceeds {limit} bytes")
    return data


class Runtime:
    def __init__(self, api: ModuleType) -> None:
        self.api = api
        config = api.Config()
        config.consume_fuel = True
        config.max_wasm_stack = _STACK
        config.parallel_compilation = False
        config.memory_reservation = _MEMORY
        config.memory_guard_size = 65536
        config.wasm_threads = False
        config.wasm_memory64 = False
        self.engine = api.Engine(config)

    def store(self, fuel: int = _FUEL) -> object:
        store = self.api.Store(self.engine)
        store.set_limits(memory_size=_MEMORY, table_elements=1 << 20,
                         instances=1, tables=1, memories=1)
        store.set_fuel(fuel)
        return store

    def run(self, data: bytes, ids: tuple[str, ...] | None = None, *, fuel: int = _FUEL) -> str:
        # The Python API also accepts text. Validate binary bytes before compiling.
        api = self.api
        api.Module.validate(self.engine, data)
        module = api.Module(self.engine, data)
        if module.imports:
            raise ValueError("the compiler oracle requires an import-free module")
        store = self.store(fuel)
        exports = api.Instance(store, module, []).exports(store)

        def i32(name: str) -> int:
            item = exports[name]
            if not isinstance(item, api.Global) or item.type(store).content != api.ValType.i32():
                raise ValueError(f"expected exported i32 global {name}")
            return int(item.value(store)) & 0xffff_ffff

        main = exports["main_function"]
        if not isinstance(main, api.Func) or main.type(store).params or main.type(store).results:
            raise ValueError("expected main_function with no arguments or results")
        main(store)
        if i32("out_of_mem") != 0:
            raise ValueError("Wasm allocation failed")
        result = i32("result")
        if ids is None:
            return "true" if wasm_oracle.boolean(result) else "false"
        memory = exports["memory"]
        if not isinstance(memory, api.Memory):
            raise TypeError("expected exported memory")
        return wasm_oracle.vector(ids, result, memory.data_len(store),
                                  lambda start, stop: bytes(memory.read(store, start, stop)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--identity", action="store_true")
    action.add_argument("--controls", action="store_true", help="compare fixtures with the pinned Node oracle")
    action.add_argument("module", type=Path, nargs="?")
    parser.add_argument("population", type=Path, nargs="?", help="ordered ID list for vector mode")
    args = parser.parse_args()
    if not args.module and args.population:
        parser.error("population requires a module")
    before = identity()
    if args.identity:
        print(json.dumps(before, sort_keys=True))
        return 0
    if sys.platform == "linux":
        import resource
        import signal

        stack = resource.getrlimit(resource.RLIMIT_STACK)[0]
        if stack != resource.RLIM_INFINITY and stack < _STACK + _MIB:
            raise ValueError("insufficient host stack for the bounded Wasm trial")
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if soft == resource.RLIM_INFINITY or soft > 4096 * _MIB:
            resource.setrlimit(resource.RLIMIT_AS, (4096 * _MIB, hard))
        signal.alarm(120)
    api = importlib.import_module("wasmtime")
    runtime = Runtime(api)
    try:
        if args.controls:
            from vos.wasm_controls import controls

            controls(runtime, ROOT)
            output = "ok Wasmtime: scalar, vector, limits and imported memory"
        else:
            ids = None
            if args.population:
                names = json.loads(bounded_file(args.population, _MIB), object_pairs_hook=unique_object)
                if not isinstance(names, list) or not names:
                    raise ValueError("expected nonempty population array")
                ids = tuple(names)
            output = runtime.run(bounded_file(args.module, 16 * _MIB), ids)
    except (api.WasmtimeError, api.Trap) as error:
        raise ValueError(f"Wasm execution refused: {error}") from error
    if identity() != before:
        raise ValueError("runtime changed during execution")
    print(output)
    return int(output == "false")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ImportError, KeyError, OSError, ValueError, TypeError) as error:
        print(f"Wasmtime trial failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
