# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the [offline package](../README.md#offline-holdfast-interface-export)
from validated FreeHold bytes. HoldFast owns replay of the reported proofs.
"""

import gzip
import json
import re
import tomllib
from itertools import accumulate, pairwise
from pathlib import PurePosixPath
from typing import Any, Final

from vos import corpus, holdfast_copy, holdfast_frontend, holdfast_handoff_census, retained_evidence
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

type Document = dict[str, Any]
type Key = tuple[str | int, ...]
type Origins = dict[str, list[int]]
type Signatures = dict[tuple[str, str], str]
type Definitions = dict[str, int | bool]

COPY_OPERATIONS: Final = frozenset({"read_extent", "write_extent", "flush", "query_geometry", "poll_status"})
_CLAIMS: Final = ["copy_bounds", "slot_modulo", "block_direction", "packet_extent"]
_REVIEWERS: Final = {"copy_live_id_binding.py", "interface_review.py", "verification_site.py"}
# Only this [client lock](../../docs/implementation/retained-evidence/holdfast-interfaces-5a30781-20261221/review.lock)
# predates both foreign authority inventories.
_PRE_AUTHORITY_LOCK: Final = "7d37e7892491d0a00d6fec87ff9afc4ed9a220f1c8af1537605c7ad92968b45d"

# For the single client source in [the reviewed lock](holdfast_interface_review.py#_client).
# These bind the declaration kind and name, located parameter and result types,
# and the exact UTF-8 contract slices from the full-surface parser.
_CLIENT_SIGNATURES: Final = {
    "Slot": "eb7d6e0b26b9adb660e799f138fc8e183f628478d4b6c4efd7d99908d1799044",
    "ReadsStatus": "cc131d204705081fb4359c9e5558fa8072e9c3197230b932fa3d7a509fbe2b44",
    "ContainsPermission": "1a247ae5ea4ad516943620377bb6f05fd9794f1dab2bfd05574f6c6ca197b76d",
    "Boundaries": "280d66a5251e178e0aebcd1528e0db810453e4d424a5b96dbcff59dd78828365",
}


def _encoded(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _locations(raw: bytes, root: Document) -> dict[Key, list[int]]:
    """Walk already validated JSON in member order, measuring whole values in UTF-8."""
    text = raw.decode("utf-8")
    offsets = list(accumulate((len(c.encode("utf-8")) for c in text), initial=0))
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    locations: dict[Key, list[int]] = {}

    def skip(index: int) -> int:
        while text[index] in " \t\r\n,:":
            index += 1
        return index

    def visit(path: Key, value: object, index: int) -> int:
        start = skip(index)
        if isinstance(value, dict):
            index = start + 1
            for key, child in value.items():
                _, index = decoder.raw_decode(text, skip(index))
                index = visit((*path, key), child, index)
            end = skip(index) + 1
        elif isinstance(value, list):
            index = start + 1
            for i, child in enumerate(value):
                index = visit((*path, i), child, index)
            end = skip(index) + 1
        else:
            _, end = decoder.raw_decode(text, start)
        locations[path] = [offsets[start], offsets[end]]
        return end

    visit((), root, 0)
    return locations


def _name(field: str) -> str:
    return field.title().replace("_", "")


def _projection(module: str, raw: bytes) -> tuple[Document, Signatures, Definitions]:
    """Derive each definition and its path from the declaration, independently of the lock."""
    root = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    positions = _locations(raw, root)
    origins: Origins = {}
    definitions: Definitions = {}

    def define(name: str, value: int | bool, *path: str | int) -> None:
        origins[name] = positions[path]
        definitions[name] = value

    if module == "FreeHold.Ring":
        world = root["worlds"][0]
        ring = world["ring"]
        for field, name in (("capacity", "Capacity"), ("index_span", "IndexSpan"),
                            ("max_batch_size", "MaxBatch"), ("session_generation", "SessionGeneration")):
            define(name, ring[field], "worlds", 0, "ring", field)
        define("SlotMask", ring["capacity"] - 1, "worlds", 0, "ring", "capacity")
        define("IndexMask", ring["index_span"] - 1, "worlds", 0, "ring", "index_span")
        operations = world["operations"]
        define("OperationCount", len(operations), "worlds", 0, "operations")
        column = world["operation_record_fields"].index("max_payload_bytes")
        maximum = max(range(len(operations)), key=lambda i: operations[i]["record"][column])
        for i, op in enumerate(operations):
            suffix = _name(op["name"])
            define("Opcode" + suffix, i, "worlds", 0, "operations", i, "name")
            limit = op["record"][column]
            define("Limit" + suffix, limit, "worlds", 0, "operations", i, "record", column)
            if i == maximum:
                define("MaxPayload", limit, "worlds", 0, "operations", i, "record", column)
    elif module == "FreeHold.Registers":
        for i, register in enumerate(root["platform"]["blkdev"]["registers"]):
            prefix = _name(register["name"])
            row = ("platform", "blkdev", "registers", i)
            define(prefix + "Offset", register["offset"], *row, "offset")
            define(prefix + "Readable", register["access"] in {"ro", "rw"}, *row, "access")
            define(prefix + "Writable", register["access"] in {"wo", "rw"}, *row, "access")
    elif module == "FreeHold.Packet":
        for field in ("object_alignment", "returned_view_descriptor_offset"):
            define(_name(field), root[field], field)
        for i, arg in enumerate(root["arguments"]):
            prefix = _name(arg["role"])
            for field in ("register", "bytes"):
                define(prefix + _name(field), arg[field], "arguments", i, field)
            define(prefix + "Readable", arg["rights"] in {"read-only", "read-write"}, "arguments", i, "rights")
            define(prefix + "Writable", arg["rights"] == "read-write", "arguments", i, "rights")
        for group in ("descriptor", "result"):
            section = group + "_fields"
            for name, item in root[section].items():
                for field in ("offset", "bytes"):
                    define(_name(group) + _name(name) + _name(field), item[field], section, name, field)
    else:
        raise ValueError(f"unsupported interface module {module}")
    # Signature spans refer to the mapped ASCII source. Origins above refer to the input JSON.
    signatures: Signatures = {}
    source = f"module {module};\n"
    for name, value in sorted(definitions.items()):
        kind = "bool" if type(value) is bool else "Nat"
        source += "\npublic definition "
        span = [len(source), len(source) + len(kind)]
        source += f"{kind} {name}() => {str(value).lower()};\n"
        result = {"kind": "type", "span": span, "name": {"text": kind, "span": span}, "arguments": []}
        signatures[module, name] = digest_bytes(_encoded({
            "kind": "definition", "name": name, "result": result, "parameters": [], "contracts": [],
        }))
    return {"source_sha256": digest_bytes(source.encode("ascii")), "origins": origins}, signatures, definitions


def _entry(files: dict[str, bytes]) -> tuple[Document, Signatures, dict[str, str]]:
    manifest = files["holdfast-package.toml"]
    spec = tomllib.loads(manifest.decode("ascii"))
    entry = {key: spec[key] for key in ("revision", "edition", "target", "modules", "dependencies")}
    entry["manifest_sha256"] = digest_bytes(manifest)
    entry["files"] = {name: digest_bytes(files[name]) for name in spec["inputs"]}
    signatures: Signatures = {}
    values: dict[str, Definitions] = {}
    entry["mappings"] = {}
    for module, binding in spec["mappings"].items():
        projection, module_signatures, values[module] = _projection(module, files[binding["input"]])
        entry["mappings"][module] = binding | projection
        signatures.update(module_signatures)
    entry["instance"] = digest_bytes(_encoded([spec["name"], entry, {}]))
    units = {_unit_name(entry, module): digest_bytes(_mapped_unit(entry, module, definitions))
             for module, definitions in values.items()}
    return entry, signatures, units


def _namespace(entry: Document, module: str) -> str:
    return f"{entry['instance']}_{module.encode('ascii').hex()}"


def _unit_name(entry: Document, module: str) -> str:
    key = _namespace(entry, module)
    return f"HoldFastUnit_{digest_bytes(key.encode('ascii'))}.v"


def _unit_header(key: str, source: str, imports: dict[str, str]) -> str:
    libraries = "Init.Datatypes Init.Nat Init.Logic Init.Specif Init.Peano."
    return "\n".join([
        "(* SPDX-License-Identifier: Apache-2.0 *)",
        f"(* HoldFast mathematical elaboration: unqualified kernel proposal. Source SHA256: {source} *)",
        "Require Import HoldFastPreludeV1.",
        f"From Corelib Require {libraries}",
        *(f"Require {unit}." for unit in imports),
        f"Module HoldFastPackage_{key}.", "",
        "Export HoldFastPreludeV1.",
        f"Import {libraries}",
        *(f"Import {unit}.HoldFastPackage_{namespace}." for unit, namespace in imports.items()),
        "", "",
    ])


def _mapped_unit(entry: Document, module: str, definitions: Definitions) -> bytes:
    """Reconstruct the linked Gallina for the two scalar kinds in a mapped package."""
    key = _namespace(entry, module)
    namespace = int(digest_bytes(key.encode("ascii")), 16)
    header = _unit_header(key, entry["mappings"][module]["source_sha256"], {})
    forms = []
    for index, (name, value) in enumerate(sorted(definitions.items())):
        # Nullary definitions take a unit argument. Each declaration consumes
        # two serials, with the module digest in the low 256 bits.
        serial = ((2 * index + 1) << 256) + namespace
        binder = f"(holdfast_v{serial} : Corelib.Init.Datatypes.unit)"
        kind = "Corelib.Init.Datatypes.bool" if type(value) is bool else "Corelib.Init.Datatypes.nat"
        literal = f"Corelib.Init.Datatypes.{str(value).lower()}" if type(value) is bool else f"({value} : {kind})"
        forms.append(f"Definition holdfast_m{key}_d{index}_{name} : (forall {binder}, {kind}) :=\n"
                     f"  (fun {binder} => {literal}).")
    return (header + "\n\n".join(forms) + f"\n\nEnd HoldFastPackage_{key}.\n").encode("ascii")


def _unit_names(entry: Document) -> set[str]:
    units = {"HoldFastPreludeV1.v", "copy_service_laws.v", "InterfaceReview.v"}
    return units | {_unit_name(entry, name) for name in entry["mappings"]}


def _links(origins: Origins) -> Origins:
    fields = {"SlotIndex": "Capacity", "CAPACITY": "Capacity", "INDEX_SPAN": "IndexSpan",
              "MAX_BATCH": "MaxBatch", "MAX_PAYLOAD": "MaxPayload", "OPERATION_COUNT": "OperationCount"}
    for operation in sorted(COPY_OPERATIONS):
        fields["LIMIT_" + operation.upper()] = "Limit" + _name(operation)
    return {name: origins[field] for name, field in fields.items()}


def _copy_origins(source: bytes, ring: bytes, links: Origins) -> Origins:
    """Check the reviewed literal, slot and opcode forms. HoldFast still owns parsing and proof."""
    source.decode("utf-8")
    # Keep original byte positions, including multibyte comments. This profile
    # has only line comments and no quoted literals or division operators.
    tokens = [token for token in re.finditer(rb"//[^\r\n]*|[A-Za-z_0-9]+|~>|==|=>|<=|[^ \t\r\n]", source)
              if not token.group().startswith(b"//")]
    words = [token.group().decode("ascii") for token in tokens]
    if (words[:5] != ["module", "Examples", ".", "CopyService", ";"]
            or any(word in {"/", "'", '"', "module"} for word in words[5:])):
        raise ValueError("unsupported copy source syntax")

    declarations: dict[str, tuple[int, int]] = {}
    depth = 0
    starts: list[int] = []
    for i, word in enumerate(words):
        if word in {"public", "private"} and depth == 0:
            starts.append(i)
        depth += (word == "{") - (word == "}")
        if depth < 0:
            raise ValueError("unbalanced copy source")
    if depth != 0 or not starts or starts[0] != 5:
        raise ValueError("invalid copy source declarations")
    for start, end in pairwise([*starts, len(words)]):
        if end - start < 3:
            raise ValueError("incomplete copy declaration")
        index = start + (3 if words[start + 1] in {"const", "definition"} else 2)
        if index >= end or words[index] in declarations:
            raise ValueError("missing or duplicate copy declaration")
        declarations[words[index]] = start, end

    def locate(name: str, expected: list[str]) -> int:
        start, end = declarations.get(name, (0, 0))
        if words[start:end] != expected:
            raise ValueError(f"wrong copy declaration for {name}")
        return start

    bounds = {name: json.loads(ring[slice(*span)], object_pairs_hook=unique_object) for name, span in links.items()}
    operations = bounds["OPERATION_COUNT"]
    bounds["OPERATION_COUNT"] = len(operations)
    capacity = bounds.pop("SlotIndex")
    if capacity != 64:
        raise ValueError("copy SlotIndex requires the reviewed 64-slot ring")
    origins: Origins = {}
    for name, value in bounds.items():
        kind = "usize" if name == "MAX_PAYLOAD" or name.startswith("LIMIT_") else "u32"
        head = ["public", "const", kind, name, "="]
        start = locate(name, [*head, f"{value}{kind}", ";"])
        origins[name] = list(tokens[start + len(head)].span())

    head = ["public", "u32", "SlotIndex", "(", "u32", "index", ")", "~>", "none",
            "ensures", "result", "<", "CAPACITY", "{", "let", "raw", "="]
    mask = ["index", "&", f"{capacity - 1}u32"]
    tail = [";", "if", "(", "raw", "<", "CAPACITY", ")", "{", "return", "raw", ";", "}", "return", "0u32", ";", "}"]
    begin = locate("SlotIndex", head + mask + tail) + len(head)
    origins["SlotIndex"] = [tokens[begin].start(), tokens[begin + len(mask) - 1].end()]

    # Equal limits need distinct bindings even if a reordering would preserve every number.
    table: list[str] = ["public", "definition", "usize", "SpecPayloadLimit", "(", "u32", "op", ")", "=>"]
    body: list[str] = [
        "public", "usize", "PayloadLimit", "(", "u32", "op", ")", "~>", "none",
        "ensures", "result", "<=", "MAX_PAYLOAD", "ensures", "result", "==", "SpecPayloadLimit", "(", "op", ")", "{",
    ]
    for i, op in enumerate(operations):
        condition = ["if", "(", "op", "==", f"{i}u32", ")"]
        limit = "LIMIT_" + op["name"].upper()
        table.extend([*condition, limit, "else"])
        body.extend([*condition, "{", "return", limit, ";", "}"])
    locate("SpecPayloadLimit", [*table, "0usize", ";"])
    locate("PayloadLimit", [*body, "return", "0usize", ";", "}"])
    return origins


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _digests(value: object, names: set[str] | None = None) -> bool:
    return (isinstance(value, dict) and bool(value) and (names is None or value.keys() == names)
            and all(_digest(sha) for sha in value.values()))


def _producer(value: object) -> Document:
    native = isinstance(value, dict) and "parser_runtime_sha256" in value
    runtime = "parser_runtime_sha256" if native else "ocamlrun_sha256"
    hashes = {"frontend_sha256", runtime, "parser_sha256", "python_sha256"}
    if (not isinstance(value, dict) or value.keys() != hashes | {"parser_inputs", "parser_toolchain", "python"}
            or not all(_digest(value[key]) for key in hashes)
            or not isinstance(value["python"], str) or not value["python"]
            or not _digests(value["parser_inputs"], holdfast_frontend.parser_inputs(native=native))
            or not isinstance(value["parser_toolchain"], dict)):
        raise ValueError("missing or invalid lock producer identity")
    toolchain = value["parser_toolchain"]
    tools = toolchain.get("binary_sha256")
    fields = {"menhir", "menhir_executable", "menhir_revision", "menhir_archive_sha512", "switch", "ocamlc",
              "ocamllex", "ocamlopt" if native else "bytecode_interpreter"}
    if (toolchain.keys() != fields | {"binary_sha256"}
            or not all(isinstance(toolchain[key], str) and toolchain[key] for key in fields)
            or not _digests(tools, {"menhir", "ocamlc", "ocamllex", "ocamlopt" if native else "ocamlrun"})
            or not re.fullmatch("[0-9a-f]{40}", toolchain["menhir_revision"])
            or not re.fullmatch("[0-9a-f]{128}", toolchain["menhir_archive_sha512"])
            or toolchain["ocamllex"] != f"The OCaml lexer generator, version {toolchain['ocamlc']}"):
        raise ValueError("invalid lock parser tool identities")
    for field, tool in (("menhir_executable", "menhir"), ("bytecode_interpreter", "ocamlrun")):
        if field in toolchain:
            path = PurePosixPath(toolchain[field])
            if not path.is_absolute() or ".." in path.parts or path.name != tool:
                raise ValueError("invalid lock parser tool identities")
    if native:
        # The native runtime digest identifies the loader and shared libraries separately from the compiler.
        if toolchain["ocamlopt"] != toolchain["ocamlc"]:
            raise ValueError("invalid native parser tool identities")
    elif tools["ocamlrun"] != value[runtime]:
        raise ValueError("invalid lock parser tool identities")
    return value


# The census covers selected source files. Each retained handoff supplies
# the complete inventory for its package frontend, independently of the
# current pilot pin. Require the stored identities before decompression.
# Earlier reviews did not bind the built tools to the packet receipt.
_REVIEW_HANDOFFS: Final[dict[str, tuple[str, str, str | None]]] = {
    holdfast_handoff_census.SCHEDULE_REVISION: (
        "holdfast-q25ba-76297bf-20261230", "c85d6d90cd6cdbaceb40c03b6eba0a041a5de1240a3fe8830cdc3eeaa4fb7703", None),
    holdfast_handoff_census.VERDICT_REVISION: (
        "holdfast-q25ba-5827a8a-20261231", "6fef8474b7473ef991a424e7568c6516c07f7b33ab131e0a6fbffafb9ecc6857", None),
    holdfast_handoff_census.STORAGE_REVISION: (
        "holdfast-q25ba-d1c0dda-20261231", "671f3a6387f31efc8a3796d47614798af7f75b62cb24ae1c74e4c67ca642d2cd", None),
    holdfast_handoff_census.OWNER_REVISION: (
        "holdfast-q25ba-a756d08-20261231", "186440dd69b294877dffa1e47b4cc647e5049b5b504f361751b3badfe9cff5db", None),
    holdfast_handoff_census.INSPECTION_REVISION: (
        "holdfast-q25ba-4004a2d-20261231", "7984c8a9ec0d4bcfd99dc6db1628d8ad9467877d3cf9bb817b787e2f6da12ad9", None),
    holdfast_handoff_census.BUNDLE_REVISION: (
        "holdfast-q25ba-4396493-20270101", "4e4d1f1aa425c279353c3c515d4c95cccd2184a275fb81b6dc981423786d3754",
        "d43ae4a1bab50dd59f5989dd910d8ba071b84eaafb50422e721b32f41afb3194"),
}


def _reviewed_producer(revision: str, producer: Document, report: Document,
                       client: tuple[bytes, object] | None) -> None:
    """Check source identities against a revision selected outside the returned reports."""
    if revision not in _REVIEW_HANDOFFS:
        raise ValueError("unknown reviewed interface revision")
    bundle, digest, packet_digest = _REVIEW_HANDOFFS[revision]
    path = corpus.find_root() / retained_evidence.EVIDENCE / bundle / "verifiedos-handoff.json.gz"
    raw = retained_evidence.read_record(path)
    if digest_bytes(raw) != digest:
        raise ValueError("reviewed source inventory digest differs")
    handoff = json.loads(gzip.decompress(raw), object_pairs_hook=unique_object)
    closure = handoff["source_closure"]
    sources = holdfast_handoff_census.reviewed_sources(revision)
    if handoff["git_revision"] != revision or any(closure.get(path) != sha for path, sha in sources.items()):
        raise ValueError("reviewed source inventory differs from census")
    if packet_digest is None:
        expected: Document = {"frontend_sha256": holdfast_copy.frontend_digest(revision, closure)}
    else:
        stored = retained_evidence.read_record(path.with_name("qualification.json.gz"))
        if digest_bytes(stored) != packet_digest:
            raise ValueError("reviewed packet receipt digest differs")
        receipt = gzip.decompress(stored)
        if digest_bytes(receipt) != handoff["packet_replay"]["receipt_sha256"]:
            raise ValueError("reviewed packet receipt differs from handoff")
        packet = json.loads(receipt, object_pairs_hook=unique_object)
        if packet["producer_revision"] != revision:
            raise ValueError("reviewed packet receipt revision differs")
        expected = holdfast_copy._producer(packet, closure, {"producer": producer})
    if producer["frontend_sha256"] != expected["frontend_sha256"]:
        raise ValueError("package frontend differs from reviewed sources")
    if producer["parser_inputs"] != {name: sources[name] for name in holdfast_frontend.parser_inputs(native=True)}:
        raise ValueError("parser inputs differ from reviewed sources")
    if packet_digest is not None and producer != expected:
        raise ValueError("package tools differ from reviewed packet receipt")
    if report["reviewer_sha256"] != {name: sources["tools/toolchain/" + name] for name in _REVIEWERS}:
        raise ValueError("interface reviewers differ from reviewed sources")
    if report["copy_source_sha256"] != sources["examples/copy_service.hf"]:
        raise ValueError("copy source differs from reviewed sources")
    if report["units_sha256"]["copy_service_laws.v"] != sources["tools/rocq/copy_service_laws.v"]:
        raise ValueError("copy laws differ from reviewed sources")
    if client is not None:
        assurance = client[1]
        if not isinstance(assurance, dict) or assurance.get("engine_sha256") != sources["tools/toolchain/assurance_presets.py"]:
            raise ValueError("assurance engine differs from reviewed sources")


def _lock_mismatch(lock: Document, entry: Document) -> str:
    """Locate a redirected mapping even when several input fields have the same value."""
    packages = lock.get("packages")
    if not isinstance(packages, dict) or not isinstance(package := packages.get("freehold"), dict):
        return "missing freehold package in lock"
    mappings = package.get("mappings")
    if not isinstance(mappings, dict):
        return "missing interface mappings in lock"
    for module, expected in entry["mappings"].items():
        actual = mappings.get(module)
        if not isinstance(actual, dict) or not isinstance(origins := actual.get("origins"), dict):
            return f"missing lock origins for {module}"
        for key, span in expected["origins"].items():
            if _encoded(origins.get(key)) != _encoded(span):
                return (f"{expected['input']}: wrong lock origin for {module}.{key}, "
                        f"expected bytes {span[0]}..{span[1]}")
        if actual.get("source_sha256") != expected["source_sha256"]:
            return f"wrong mapped definitions for {module}"
    return "lock differs from the canonical interface package"


def _client_build(build: Document, lock_sha256: str, entry: Document, review: Document, units: Document) -> str:
    """Check the linked build against the standalone units and the reviewed importing module."""
    client = "Review.Interfaces"
    imports = entry["mappings"]
    if (not isinstance(order := build.get("build_order"), list)
            or not all(isinstance(module, str) for module in order)
            or len(order) != len(imports) + 1 or order[-1] != client or set(order[:-1]) != imports.keys()):
        raise ValueError("invalid linked client build order")
    modules = build.get("modules")
    if (not isinstance(modules, dict) or not isinstance(row := modules.get(client), dict)
            or not isinstance(digest := row.get("gallina_sha256"), str) or not _digest(digest)):
        raise ValueError("invalid linked client Gallina digest")
    expected: Document = {}
    for module, mapping in imports.items():
        unit = _unit_name(entry, module)
        expected[module] = {
            "instance": entry["instance"], "source_sha256": mapping["source_sha256"],
            "gallina_sha256": units[unit], "file": unit, "dependencies": [],
        }
    expected[client] = {
        "instance": review["instance"], "source_sha256": review["files"]["Interfaces.hf"],
        "gallina_sha256": digest, "file": _unit_name(review, client), "dependencies": sorted(imports),
    }
    if build != {"status": "elaborated", "lock_sha256": lock_sha256, "build_order": order, "modules": expected}:
        raise ValueError("linked client build differs from the lock or standalone module identities")
    return digest


# The arithmetic library and the derivation discharging the two slot goals
# belong to the external producer. Bind their exact bytes separately from
# the reconstructed statements, witnesses and boundary tests.
_AFFINE_SUPPORT: Final = "d136366b2b4469aded54a8b3eecb9fe9cb10e1f071fd649d0d866a52b42e3cbf"
_SLOT_PROOF: Final = "4fe94a8cb7976375982bdd4f8afccdb83d8dd68fd74a47fbc715370dc22ea5da"


def _client_terms(entry: Document, review: Document) -> tuple[str, str]:
    """Rebuild the reviewed client's definitions on either side of the slot arithmetic proof."""
    key = _namespace(review, "Review.Interfaces")
    namespace = int(digest_bytes(key.encode("ascii")), 16)
    local = f"holdfast_m{key}_d"
    data = "Corelib.Init.Datatypes"
    logic = "Corelib.Init.Logic"
    nat = "Corelib.Init.Nat"
    number, boolean = f"{data}.nat", f"{data}.bool"

    def variable(index: int) -> str:
        return f"holdfast_v{(index << 256) + namespace}"

    def imported(module: str, name: str) -> str:
        module = f"FreeHold.{module}"
        ordinal = sorted(entry["mappings"][module]["origins"]).index(name)
        return f"(@holdfast_m{_namespace(entry, module)}_d{ordinal}_{name} {data}.tt)"

    def true(expression: str) -> str:
        return f"(@{logic}.eq {boolean} {expression} {data}.true)"

    def definition(name: str, parameter: str, result: str) -> str:
        return f"Definition {local}{name} : (forall {parameter}, {result}) :=\n  (fun {parameter} => "

    index, capacity = variable(1), imported("Ring", "Capacity")

    def goals(lap: str, slot: str) -> str:
        bound = true(f"(@{nat}.ltb {slot} {capacity})")
        position = f"(@{nat}.add (@{nat}.mul {capacity} {lap}) {slot})"
        return f"{bound} (@{logic}.eq {number} {index} {position})"

    def slots(lap: str, slot: str) -> str:
        return f"(fun ({slot} : {number}) => (@{logic}.and {goals(lap, slot)}))"

    def laps(lap: str, slot: str) -> str:
        return f"(fun ({lap} : {number}) => (@{logic}.ex {number} {slots(lap, slot)}))"

    # The statement and the two dependent introductions bind fresh variables.
    statement = f"(@{logic}.ex {number} {laps(variable(2), variable(3))})"
    quotient = f"(@{nat}.div {index} {capacity})"
    remainder = f"(@{nat}.modulo {index} {capacity})"
    witness = (
        definition("0_Slot", f"({index} : {number})", statement)
        + f"(@{logic}.ex_intro {number} {laps(variable(5), variable(6))} {quotient} "
        f"(@{logic}.ex_intro {number} {slots(quotient, variable(6))} {remainder} "
        f"(@{logic}.conj {goals(quotient, remainder)} "
    )

    offset, size = variable(10), variable(12)
    status = imported("Registers", "StatusOffset")
    readable = imported("Registers", "StatusReadable")
    start = imported("Packet", "DescriptorWritePermissionOffset")
    width = imported("Packet", "DescriptorWritePermissionBytes")
    forms = [
        definition("1_ReadsStatus", f"({offset} : {number})", boolean)
        + f"(@holdfast_and (@{nat}.eqb {offset} {status}) {readable})).",
        definition("2_ContainsPermission", f"({size} : {number})", boolean)
        + f"(@{nat}.leb (@{nat}.add {start} {width}) {size})).",
    ]
    assertions = (
        f"(@{local}1_ReadsStatus {status})",
        f"(@holdfast_not (@{local}1_ReadsStatus {imported('Registers', 'CommandOffset')}))",
        f"(@holdfast_not {imported('Registers', 'StatusWritable')})",
        f"(@holdfast_not {imported('Registers', 'CommandReadable')})",
        imported("Registers", "CommandWritable"),
        f"(@holdfast_not {imported('Packet', 'PacketDescriptorWritable')})",
        f"(@{local}2_ContainsPermission {imported('Packet', 'PacketDescriptorBytes')})",
        f"(@holdfast_not (@{local}2_ContainsPermission (32 : {number})))",
    )
    for i, assertion in enumerate(assertions):
        name = "3_Boundaries" + (f"_ensures_{i}" if i else "")
        forms.append(definition(name, f"({variable(14)} : {data}.unit)", true(assertion))
                     + f"(@{logic}.eq_refl {boolean} {assertion})).")
    return witness, "\n\n" + "\n\n".join(forms)


def _client_bundle(bundle: object, build: Document, entry: Document, review: Document,
                   units: Document) -> dict[str, str]:
    """Check every emitted file against the validated build and the standalone prelude."""
    prelude = "HoldFastPreludeV1.v"
    modules = build["modules"]
    expected: dict[str, str] = {prelude: units[prelude]}
    for module in build["build_order"]:
        row = modules[module]
        expected[row["file"]] = row["gallina_sha256"]
    if (not isinstance(bundle, dict) or not isinstance(files := bundle.get("files"), dict)
            or files.keys() != expected.keys() or bundle != {
                "schema": 2, "lock_sha256": build["lock_sha256"], "prelude_sha256": expected[prelude],
                "modules": modules, "file_order": list(expected), "files": files,
            }):
        raise ValueError("linked bundle inventory differs from the build or standalone prelude")
    for name, digest in expected.items():
        text = files[name]
        if not isinstance(text, str) or digest_bytes(text.encode("utf-8")) != digest:
            raise ValueError(f"linked bundle bytes differ for {name}")
    client = "Review.Interfaces"
    key = _namespace(review, client)
    imports = {_unit_name(entry, name).removesuffix(".v"): _namespace(entry, name)
               for name in sorted(entry["mappings"])}
    header = _unit_header(key, review["files"]["Interfaces.hf"], imports)
    body = files[modules[client]["file"]]
    footer = f"\n\nEnd HoldFastPackage_{key}.\n"
    if not body.startswith(header) or not body.endswith(footer):
        raise ValueError("linked client source, namespace or imports differ")
    witness, definitions = _client_terms(entry, review)
    support, found, rest = body[len(header):-len(footer)].partition(witness)
    if not found or not rest.endswith(definitions):
        raise ValueError("linked client slot witness, definitions or boundary assertions differ")
    if (digest_bytes(support.encode()) != _AFFINE_SUPPORT
            or digest_bytes(rest[:-len(definitions)].encode()) != _SLOT_PROOF):
        raise ValueError("linked client arithmetic support or slot proof differs")
    return expected


def _client(entry: Document, producer: Document, signatures: Signatures, units: Document,
            raw: bytes, report: object, build: object | None = None, bundle: object | None = None) -> Document:
    """Compare the [review client](../README.md#offline-holdfast-interface-export) to the same mapped package."""
    review: Document = {
        "edition": "math-2", "revision": "v1", "target": "rocq-gallina", "dependencies": {"freehold": "v1"},
        "modules": {"Review.Interfaces": "Interfaces.hf"},
        "files": {"Interfaces.hf": "55bf86fab33529ba803420b5ac3a6ff255dccf0728fc8ca2e2253069c1eeaad3"},
        "manifest_sha256": "659d186e86a3e716cc4cea79029f0b916b69080401f470ad7a33f0b771c2acc1",
    }
    review["instance"] = digest_bytes(_encoded(["review", review, {"freehold": entry["instance"]}]))
    packages = {"review": review, "freehold": entry}
    closure = {"root": ["review", "v1"], "packages": packages, "producer": producer}
    if raw != _encoded({"schema": 1, **closure}) + b"\n":
        raise ValueError("client lock differs from the reviewed client, producer or mapped package")
    if not isinstance(report, dict) or not isinstance(claims := report.get("claims"), list) or not claims:
        raise ValueError("missing client assurance claims")

    proofs = {"Slot": "theorem", "Boundaries": "lemma"}
    declarations = {name: dict.fromkeys(row["origins"], "baseline") for name, row in entry["mappings"].items()}
    declarations["Review.Interfaces"] = {**proofs, "ReadsStatus": "baseline", "ContainsPermission": "baseline"}
    modules: Document = {}
    expected = {}

    def counts(size: int) -> dict[str, int]:
        return {"established": size, "checked-on-success": 0, "conditional": 0, "unestablished": 0}

    for module, roles in declarations.items():
        package = "review" if module == "Review.Interfaces" else "freehold"
        modules[module] = {
            "package": package, "instance": packages[package]["instance"], "assumptions": [],
            "effects_checked": True, "claims_total": len(roles), "by_status": counts(len(roles)),
        }
        for name, role in roles.items():
            expected[module, name] = (package, role)
    bindings: set[str] = set()
    for row in claims:
        if (not isinstance(row, dict) or not isinstance(module := row.get("module"), str)
                or not isinstance(name := row.get("declaration"), str)
                or (module, name) not in expected):
            raise ValueError("duplicate or unexpected client assurance claim")
        package, role = expected.pop((module, name))
        binding = row.get("binding_sha256")
        if not isinstance(binding, str) or not _digest(binding) or binding in bindings:
            raise ValueError(f"invalid or repeated client claim binding for {module}.{name}")
        bindings.add(binding)
        baseline = role == "baseline"
        if row != {
            "package": package, "module": module, "declaration": name, "clause_role": role,
            "endpoint": "source-verified", "status": "established", "assumptions": [], "assumption_paths": [],
            "establishing_outcome": "baseline-safety" if baseline else "kernel-proof", "binding_sha256": binding,
            "reason": ("baseline type, ownership, and effect safety established" if baseline
                       else "discharged by kernel-checked proof"),
        }:
            raise ValueError(f"wrong client assurance claim for {module}.{name}")
    if expected:
        raise ValueError("missing client assurance claim")

    scope = {"preset": "safe", "endpoint": "source-verified", "required_properties": ["type-safety", "ownership", "effects"]}
    policy: Document = {**scope, "scope": "baseline", "external_assumptions": [], "approved_environment": [],
                        "pending_required_goals": "reject", "project_added_axioms": "reject", "selected_claims": []}
    coverage: Document = {**scope, "kernel_checked": True, "modules": modules, "claim_counts": counts(len(claims)),
                          "assumption_paths": [], "assumptions": [], "missing_coverage": [], "missing_property_evidence": [],
                          "reachable_modules": sorted(modules), "reachable_packages": sorted(packages)}
    lock_sha256 = digest_bytes(raw)
    if lock_sha256 != _PRE_AUTHORITY_LOCK:
        policy["foreign_grants"] = []
        coverage["foreign_requirements"] = []
    required = {
        "status": "accepted", "preset": "safe", "endpoint": "source-verified", "violations": [],
        "policy": policy,
        "lock_sha256": lock_sha256, "closure_sha256": digest_bytes(_encoded(closure)),
        "claims_sha256": digest_bytes(_encoded(claims)),
        "dependency_edges": [{"from": "review", "to": "freehold", "revision": "v1", "kind": "package-dependency"}],
        "coverage": coverage,
    }
    if report.keys() != required.keys() | {"engine_sha256", "claims"} or not _digest(report["engine_sha256"]):
        raise ValueError("invalid client assurance report or engine identity")
    for key, value in required.items():
        if _encoded(report[key]) != _encoded(value):
            raise ValueError(f"client assurance report mismatch: {key}")

    result: Document = {"instance": review["instance"], "reported_kernel_proofs": sorted(proofs), "claims": len(claims)}
    if build is not None:
        if not isinstance(build, dict):
            raise ValueError("expected a linked client build report object")
        result["checked_client_gallina_sha256"] = _client_build(build, lock_sha256, entry, review, units)
        if bundle is not None:
            result["checked_bundle_sha256"] = _client_bundle(bundle, build, entry, review, units)
    # The standalone report supplies each import's Gallina identity. A linked
    # build supplies the remaining module for the client's own declarations.
    context = {
        "lock_sha256": lock_sha256, "closure_sha256": required["closure_sha256"],
        "kernel_checked": True, "engine_sha256": report["engine_sha256"], "policy_sha256": digest_bytes(_encoded(policy)),
        "endpoint": policy["endpoint"],
    }
    for row in claims:
        package, module, name = row["package"], row["module"], row["declaration"]
        if package == "freehold":
            signature = signatures[module, name]
            source = entry["mappings"][module]["source_sha256"]
            gallina = units[_unit_name(entry, module)]
        elif build is not None:
            signature = _CLIENT_SIGNATURES[name]
            source = review["files"]["Interfaces.hf"]
            gallina = result["checked_client_gallina_sha256"]
        else:
            continue
        binding = digest_bytes(_encoded({
            **context, "package": package, "package_instance": packages[package]["instance"],
            "module": module, "declaration": name, "clause_role": row["clause_role"],
            "signature_sha256": signature, "source_sha256": source, "gallina_sha256": gallina,
        }))
        if binding != row["binding_sha256"]:
            kind = "mapped" if package == "freehold" else "client"
            raise ValueError(f"wrong {kind} assurance binding for {module}.{name}")
    return result


def compare(files: dict[str, bytes], raw: bytes, lock: object, report: object, *,
            client: tuple[bytes, object] | None = None, copy_source: bytes | None = None,
            client_build: object | None = None, client_bundle: object | None = None,
            reviewed_revision: str | None = None) -> dict[str, object]:
    """Compare one external lock and report to a validated standalone package."""
    if not isinstance(lock, dict) or not lock or not isinstance(report, dict) or not report:
        raise ValueError("expected nonempty lock and report objects")
    producer = _producer(lock.get("producer"))
    entry, signatures, mapped_units = _entry(files)
    expected = {"schema": 1, "root": ["freehold", "v1"], "packages": {"freehold": entry}, "producer": producer}
    if raw != _encoded(expected) + b"\n":
        raise ValueError(_lock_mismatch(lock, entry))

    mappings = entry["mappings"]
    inputs = {name: entry["files"][row["input"]] for name, row in mappings.items()}
    required = {"lock_sha256": digest_bytes(raw), "inputs_sha256": inputs, "claims": _CLAIMS,
                "status": "kernel-checked", "scope": "development interface comparison", "assumptions": []}
    if report.keys() != required.keys() | {"utf8_byte_links", "copy_source_sha256", "reviewer_sha256", "units_sha256"}:
        raise ValueError("unexpected interface report fields")
    for key, value in required.items():
        if report[key] != value:
            raise ValueError(f"interface report mismatch: {key}")
    if (not _digest(report["copy_source_sha256"]) or not _digests(report["reviewer_sha256"], _REVIEWERS)
            or not _digests(report["units_sha256"], _unit_names(entry))):
        raise ValueError("missing or invalid interface review identities")
    for module in mappings:
        name = _unit_name(entry, module)
        if report["units_sha256"][name] != mapped_units[name]:
            raise ValueError(f"mapped Gallina differs from the declaration for {module}")
    links = report["utf8_byte_links"]
    expected_links = _links(mappings["FreeHold.Ring"]["origins"])
    if not isinstance(links, dict) or links.keys() != expected_links.keys():
        raise ValueError("interface report link inventory differs")
    copy_spans: list[tuple[int, int, str]] = []
    for name, span in expected_links.items():
        link = links[name]
        if (not isinstance(link, dict) or link.keys() != {"ring_span", "copy_span"}
                or _encoded(link["ring_span"]) != _encoded(span)):
            raise ValueError(f"wrong ring origin for {name}")
        copy = link["copy_span"]
        if (not isinstance(copy, list) or len(copy) != 2 or not all(type(n) is int for n in copy)
                or not 0 <= copy[0] < copy[1] <= 65_536):
            raise ValueError(f"invalid copy span for {name}")
        copy_spans.append((copy[0], copy[1], name))
    # Two bounds can share a ring value, but their source literals and
    # the SlotIndex mask expression occupy distinct byte ranges.
    for (_, end, left), (start, _, right) in pairwise(sorted(copy_spans)):
        if end > start:
            raise ValueError(f"overlapping copy origins for {left} and {right}")
    result: Document = {}
    if reviewed_revision is not None:
        _reviewed_producer(reviewed_revision, producer, report, client)
        result["reviewed_revision"] = reviewed_revision
    if client_bundle is not None and client_build is None:
        raise ValueError("linked bundle requires the client build report")
    if client is not None:
        result["client"] = _client(entry, producer, signatures, report["units_sha256"], *client,
                                   build=client_build, bundle=client_bundle)
    elif client_build is not None:
        raise ValueError("linked build requires the client lock and assurance report")
    if copy_source is not None:
        if digest_bytes(copy_source) != report["copy_source_sha256"]:
            raise ValueError("copy source digest differs from interface report")
        ring = files[mappings["FreeHold.Ring"]["input"]]
        origins = _copy_origins(copy_source, ring, expected_links)
        for name, span in origins.items():
            if links[name]["copy_span"] != span:
                raise ValueError(f"wrong copy origin for {name}, expected bytes {span[0]}..{span[1]}")
        result["checked_copy_origins"] = origins
    return {**result,
            "status": "compared", "scope": "offline interface consistency", "instance": entry["instance"],
            "reported_claims": report["claims"], "frontend_sha256": producer["frontend_sha256"],
            "mapped_sha256": {name: row["source_sha256"] for name, row in mappings.items()}}
