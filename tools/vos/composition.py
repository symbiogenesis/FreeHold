# SPDX-License-Identifier: Apache-2.0
"""Checked production composition choices and incomplete, bound projections.

The roster owns executable status. These projections bind declarations and bytes;
neither a derivation reference nor a build record supplies admission evidence.
"""

import hashlib
import json
import re
from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast, override

from vos import (
    asm,
    boot,
    composer,
    package_artifacts,
    receipts,
    source_bindings,
    supervisor_manifest,
)
from vos import image as elf_image
from vos.jsonutil import unique_object
from vos.schema import strict_integer_validator

if TYPE_CHECKING:
    from vos.schema import Validator

SCHEMA = "tools/composer/composition.schema.json"
PACKAGE_SCHEMA = "tools/composer/package.schema.json"
EXAMPLE = "tools/composer/m8a-composition.json"
GENERATED = "tools/composer/generated"
PRODUCERS = source_bindings.sources("projection")
OUTPUTS = ("manifest.json", "manifest.c", "graph-input.json", "recipe-members.json",
           "admission-request.json")


class CompositionError(ValueError):
    """A composition, projection or build binding fails its boundary."""


@dataclass
class _Session:
    """Per-call path and schema cache without caching bound file contents across phases."""

    root: Path
    root_resolved: Path
    paths: dict[str, Path] = field(default_factory=dict)
    package_validator: Any = None
    composition_validator: Any = None
    bindings: source_bindings._Session | None = None


_ACTIVE_SESSION: ContextVar[_Session | None] = ContextVar("_ACTIVE_SESSION", default=None)
_ACTIVE_CHECKED: ContextVar[set[tuple[str, str]] | None] = ContextVar("_ACTIVE_CHECKED", default=None)


@contextmanager
def _session_scope(root: Path) -> Generator[_Session]:
    existing = _ACTIVE_SESSION.get()
    if existing is not None and existing.root == root:
        yield existing
        return
    session = _Session(root=root, root_resolved=root.resolve())
    token = _ACTIVE_SESSION.set(session)
    try:
        yield session
    finally:
        _ACTIVE_SESSION.reset(token)


@contextmanager
def _checked_scope() -> Generator[set[tuple[str, str]]]:
    checked: set[tuple[str, str]] = set()
    token = _ACTIVE_CHECKED.set(checked)
    try:
        yield checked
    finally:
        _ACTIVE_CHECKED.reset(token)


def digest(data: bytes) -> str:
    return receipts.digest_bytes(data)


def _path(root: Path, relative: str) -> Path:
    session = _ACTIVE_SESSION.get()
    if session is not None and session.root == root and (cached := session.paths.get(relative)) is not None:
        return cached
    root_resolved = session.root_resolved if session is not None and session.root == root else root.resolve()
    path = (root / relative).resolve()
    if (Path(relative).is_absolute() or "\\" in relative or ".." in Path(relative).parts
            or not path.is_relative_to(root_resolved)):
        raise CompositionError(f"path must stay relative to the checkout: {relative}")
    if session is not None and session.root == root:
        session.paths[relative] = path
    return path


def reference(root: Path, relative: str) -> dict[str, str]:
    """Bind existing source bytes without implying a producer or proof verdict."""
    return {"path": relative, "sha256": digest(_path(root, relative).read_bytes())}


def _json(path: Path, expected_sha256: str | None = None) -> object:
    data = path.read_bytes()
    if expected_sha256 is not None and digest(data) != expected_sha256:
        raise CompositionError(f"stale source binding: {path}")
    return _decode_json(path, data)


def _decode_json(path: Path, data: bytes) -> object:
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError) as error:
        raise CompositionError(f"cannot read {path}: {error}") from error


class _SchemaTypeError(Exception):
    """Internal marker so non-object schemas raise CompositionError outside the cache."""


class _SchemaBytes:
    """Hashable cache key holding `(sha256, byte_length)` without retaining schema bytes."""

    __slots__ = ("digest", "length", "raw")

    def __init__(self, digest: bytes, length: int, raw: bytes) -> None:
        self.digest = digest
        self.length = length
        self.raw = raw

    @override
    def __hash__(self) -> int:
        return hash((self.digest, self.length))

    @override
    def __eq__(self, other: object) -> bool:
        return isinstance(other, _SchemaBytes) and self.digest == other.digest and self.length == other.length


@lru_cache(maxsize=64)
def _cached_schema_validator(key: _SchemaBytes) -> Validator:
    schema = json.loads(key.raw, object_pairs_hook=unique_object)
    if not isinstance(schema, dict):
        raise _SchemaTypeError
    key.raw = b""
    return strict_integer_validator(schema, owned=True)


def _schema_validator(path: Path, kind: str) -> Validator:
    data = path.read_bytes()
    key = _SchemaBytes(hashlib.sha256(data).digest(), len(data), data)
    try:
        return _cached_schema_validator(key)
    except (ValueError, UnicodeError) as error:
        raise CompositionError(f"cannot read {path}: {error}") from error
    except _SchemaTypeError as error:
        raise CompositionError(f"{kind} schema must be an object") from error


def _package(root: Path, member: dict[str, Any]) -> dict[str, Any] | None:
    """Bind a source-owned package inventory; unresolved handlers remain explicit.

    Legacy HandlerGraph descriptors keep their comparison format. A production
    package inventory is separate from that numeric descriptor and carries no
    executable, interface-refinement or admission verdict.
    """
    ref = member["descriptor"]
    if ref is None:
        return None
    value = _json(_path(root, ref["path"]), ref["sha256"])
    if not isinstance(value, dict) or value.get("package_id") != member["package_id"]:
        raise CompositionError(f"{member['id']}: descriptor package identity differs")
    if "schema_version" not in value:
        return {"package_id": value["package_id"], "sources": [], "interfaces": [],
                "handler_graph": value}
    session = _ACTIVE_SESSION.get()
    validator = session.package_validator if session is not None and session.root == root else None
    if validator is None:
        validator = _schema_validator(_path(root, PACKAGE_SCHEMA), "package")
        if session is not None and session.root == root:
            session.package_validator = validator
    errors = list(validator.findings(value))
    if errors or type(value["schema_version"]) is not int:
        detail = f"{errors[0].json_path}: {errors[0].message}" if errors else "expected an integer version"
        raise CompositionError(f"{member['id']}: package descriptor schema: {detail}")
    names = [interface["id"] for interface in value["interfaces"]]
    if len(set(names)) != len(names):
        raise CompositionError(f"{member['id']}: duplicate package interface identity")
    for source in (*value["sources"], *(interface["source"] for interface in value["interfaces"])):
        _bound(root, source)
    graph = value["handler_graph"]
    return {**value, "handler_graph": None if graph is None else
            {"package_id": value["package_id"], **graph}}


def _package_sources(package: dict[str, Any]) -> list[dict[str, str]]:
    return [*package["sources"], *(interface["source"] for interface in package["interfaces"])]


def _bound(root: Path, ref: object) -> None:
    if (not isinstance(ref, dict) or set(ref) != {"path", "sha256"}
            or not isinstance(ref["path"], str) or not isinstance(ref["sha256"], str)):
        raise CompositionError("malformed source binding: expected string path and sha256 fields")
    checked = _ACTIVE_CHECKED.get()
    key = (ref["path"], ref["sha256"])
    if checked is not None and key in checked:
        return
    if reference(root, ref["path"]) != ref:
        raise CompositionError(f"stale source binding: {ref['path']}")
    if checked is not None:
        checked.add(key)


def _placements(root: Path, raw: dict[str, Any], roster: boot.Roster) -> None:
    configuration = _path(root, raw["configuration"]["path"])
    snapshot = configuration.read_bytes()
    if digest(snapshot) != raw["configuration"]["sha256"]:
        raise CompositionError(f"stale source binding: {raw['configuration']['path']}")
    memory = boot.regions(configuration, snapshot=snapshot)
    extents: list[tuple[str, int, int]] = []
    for member in raw["members"]:
        placement = member["placement"]
        if placement is None:
            continue
        if roster.by_id()[member["id"]].kind != "image":
            raise CompositionError(f"{member['id']}: only image members have main-die placement")
        for section in ("text", "data"):
            start = int(placement[f"{section}_base"], 16)
            size = placement[f"{section}_bytes"]
            if start % (4 if section == "text" else 8):
                raise CompositionError(f"{member['id']} {section}: misaligned placement")
            if not any(region.holds(start, size)
                       and (region.executable if section == "text" else region.writable)
                       for region in memory):
                raise CompositionError(f"{member['id']} {section}: misplaced extent")
            extents.append((f"{member['id']} {section}", start, size))
    for extent_field, width in (("tohost", boot.HTIF_BYTES), ("graph_placement", None),
                                ("manifest_base", supervisor_manifest.SLOT)):
        value = raw.get(extent_field)
        if value is None:
            continue
        start = int(value if width is not None else value["base"], 16)
        size = width if width is not None else value["bytes"]
        if ((width is not None and start % width)
                or not any(region.holds(start, size) and (extent_field != "tohost" or region.writable)
                           for region in memory)):
            raise CompositionError(f"{extent_field}: misplaced extent")
        extents.append((extent_field, start, size))
    for index, (name, start, size) in enumerate(extents):
        for other, base, length in extents[:index]:
            if start < base + length and base < start + size:
                raise CompositionError(f"{name} overlaps {other}")


def _graph(root: Path, raw: dict[str, Any], roster: boot.Roster) -> composer.Evaluation | None:
    descriptors = []
    excluded_roles = {
        index: "non-image" if member.kind != "image" else "bootstrap-only"
        for index, member in enumerate(roster.members)
        if member.kind != "image" or member.id == "mmode-firmware"
    }
    graph_context = raw["graph"] if raw["graph"] is not None else {
        "type_count": 0, "intent_count": 0, "world_count": 0,
        "inventory": [], "verified_parsers": [], "ring_depth_ceiling": 0}
    with _session_scope(root), _checked_scope():
        for index, member in enumerate(raw["members"]):
            package = _package(root, member)
            if package is None or package["handler_graph"] is None:
                continue
            descriptor = package["handler_graph"]
            try:
                # Even a partially resolved input must reject a malformed present
                # descriptor. Keep its original owner and target roster indices.
                parsed = composer.parse_document({"schema_version": 1, "descriptors": [descriptor], "roster": [0],
                                                  **graph_context})
            except composer.ComposerError as error:
                raise CompositionError(f"{member['id']}: malformed descriptor: {error}") from error
            known = parsed.descriptors[0]
            for edge in known.desc_edges:
                if edge.edge_owner != index:
                    raise CompositionError(f"{member['id']}: handler edge claims another owner")
                if index in excluded_roles:
                    raise CompositionError(f"{member['id']}: {excluded_roles[index]} member cannot own a handler edge")
                if edge.edge_target >= len(roster.members):
                    raise CompositionError(f"{member['id']}: typed handler graph: a declared edge is refused "
                                           "(target outside the roster)")
                if edge.edge_target in excluded_roles:
                    target = roster.members[edge.edge_target].id
                    role = excluded_roles[edge.edge_target]
                    raise CompositionError(f"{member['id']}: handler edge targets {role} member {target}")
            if raw["graph"] is not None:
                context = replace(parsed, roster=tuple(range(len(raw["members"]))))
                if any(not all(composer.edge_conjuncts_for_manifest(context, edge, known.desc_manifest))
                       for edge in known.desc_edges):
                    raise CompositionError(f"{member['id']}: typed handler graph: a declared edge is refused")
            descriptors.append(descriptor)
    if raw["graph"] is None or len(descriptors) != len(raw["members"]):
        return None
    try:
        result = composer.parse_document({"schema_version": 1, "descriptors": descriptors,
                                          "roster": list(range(len(descriptors))), **raw["graph"]})
    except composer.ComposerError as error:
        raise CompositionError(f"typed handler graph: {error}") from error
    # The reference filter can drop malformed edges. Production declarations must
    # retain every declared relation, rather than silently using that fixture rule.
    try:
        evaluated = composer.evaluate(result)
        if evaluated.refused:
            raise CompositionError("typed handler graph: a declared edge is refused")
        _ = evaluated.routes
    except composer.ComposerError as error:
        raise CompositionError(f"typed handler graph: {error}") from error
    placement = raw["graph_placement"]
    if placement is not None and len(evaluated.data) > placement["bytes"]:
        raise CompositionError("typed handler graph exceeds its reserved extent")
    return evaluated


def _load(root: Path, source: str) -> tuple[dict[str, Any], dict[str, str], boot.Roster, dict[str, str]]:
    """Validate declarations and retain their exact input byte identity."""
    with _session_scope(root), _checked_scope():
        session = _ACTIVE_SESSION.get()
        validator = session.composition_validator if session is not None and session.root == root else None
        if validator is None:
            validator = _schema_validator(_path(root, SCHEMA), "composition")
            if session is not None and session.root == root:
                session.composition_validator = validator
        path = _path(root, source)
        data = path.read_bytes()
        raw = _decode_json(path, data)
        # JSON Schema accepts integral floats as integers. The typed graph and C
        # manifest require actual integer values, without coercing declared bytes.
        errors = list(validator.findings(raw))
        if errors:
            raise CompositionError(f"composition schema: {errors[0].json_path}: {errors[0].message}")
        raw = cast("dict[str, Any]", raw)
        # The schema version is a const, so the integer type checker does not see it.
        if type(raw["schema_version"]) is not int:
            raise CompositionError("composition schema: $.schema_version: expected an integer")
        roster_data = _path(root, boot.CONTRACT).read_bytes()
        roster = boot.load_roster(root, boot.CONTRACT, snapshot=roster_data)
        roster_binding = {"path": boot.CONTRACT, "sha256": digest(roster_data)}
        names = [m["id"] for m in raw["members"]]
        if names != [m.id for m in roster.members]:
            raise CompositionError("members must match the real roster once each, in declaration order")
        producers = {p["id"]: p for p in raw["producers"]}
        if len(producers) != len(raw["producers"]):
            raise CompositionError("duplicate producer identity")
        for producer in raw["producers"]:
            for ref in producer["sources"]:
                _bound(root, ref)
        _bound(root, raw["configuration"])
        slots: set[str] = {"main-die-image"}
        for member in raw["members"]:
            declared = roster.by_id()[member["id"]]
            if member["package_id"] != member["id"]:
                raise CompositionError(f"{member['id']}: package identity must equal the roster member")
            producer = member["producer"]
            if producer is not None and producer not in producers:
                raise CompositionError(f"{member['id']}: unknown producer identity")
            for ref in member["sources"]:
                _bound(root, ref)
            for ref in (member["descriptor"], member["derivation"]["source"]):
                if ref is not None:
                    _bound(root, ref)
            for slot in (member["artifact_slot"], member["derivation"]["slot"]):
                if slot in slots:
                    raise CompositionError(f"duplicate symbolic slot: {slot}")
                slots.add(slot)
            if ((declared.kind != "image" and member["entry"] is not None)
                    or (declared.kind == "image" and member["entry"] not in (None, "_start"))):
                raise CompositionError(f"{member['id']}: entry differs from the roster contract")
            if declared.kind == "offline" and member["admission_tier"] is not None:
                raise CompositionError("offline checkers cannot certify themselves")
            if declared.kind != "image" and member["imports"]:
                raise CompositionError(f"{member['id']}: only image members have image imports")
            for symbol, target in member["imports"].items():
                if (re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", symbol) is None
                        or symbol in ("tohost", supervisor_manifest.SYMBOL)
                        or target == member["id"] or target not in roster.by_id()
                        or roster.by_id()[target].kind != "image"):
                    raise CompositionError(f"{member['id']}: invalid image import {symbol}")
        image_order = [m.id for m in roster.image_members()]
        if raw["startup"]["order"] != image_order[image_order.index("supervisor") + 1:]:
            raise CompositionError("supervisor startup order contradicts the roster ranks")
        order = raw["startup"]["order"]
        for relation in (raw["startup"]["dependencies"], raw["supervisor"]["authority"]):
            pairs = [(edge["member"], edge["requires"]) for edge in relation]
            if len(set(pairs)) != len(pairs):
                raise CompositionError("duplicate startup or authority relation")
            if any(a not in order or b not in order or order.index(b) >= order.index(a)
                   for a, b in pairs):
                raise CompositionError("relation conflicts with supervisor startup order")
        required = {"member": "storage", "requires": "crypto-core"}
        if required not in raw["startup"]["dependencies"] or required not in raw["supervisor"]["authority"]:
            raise CompositionError("storage must depend on and hold an entry to crypto-core")
        policy = raw["supervisor"]["policy"]
        if (not order or len(order) > 16 or policy["restart_members"] >= 1 << len(order)
                or any(clear > threshold for clear, threshold in
                       zip(policy["clear_threshold"], policy["threshold"], strict=True))
                or any(delay > policy["ceiling"] for delay in policy["backoff"])):
            raise CompositionError("supervisor policy violates the immutable C manifest bounds")
        _placements(root, raw, roster)
        if raw.get("manifest_base") is not None:
            supervisor_manifest.manifest_bytes(_manifest(raw))
        _graph(root, raw, roster)
        return raw, {"path": source, "sha256": digest(data)}, roster, roster_binding


def review_graph(root: Path, source: str) -> composer.Evaluation:
    """Reconstruct the exact typed graph from checked package descriptors."""
    with _session_scope(root):
        raw, _, roster, _ = _load(root, source)
        graph = _graph(root, raw, roster)
    if graph is None:
        raise CompositionError("unresolved typed graph or package descriptors")
    return graph


def load(root: Path, source: str = EXAMPLE) -> dict[str, Any]:
    """Read the strict schema and check its owners, separate relations and bindings."""
    return _load(root, source)[0]


def _binding(root: Path, raw: dict[str, Any], input_binding: dict[str, str],
             roster_binding: dict[str, str]) -> dict[str, object]:
    with _session_scope(root), _checked_scope():
        # Rechecking the parsed snapshot refuses drift; hashing a fresh read here
        # could otherwise bind declarations derived from different input bytes.
        _bound(root, input_binding)
        _bound(root, roster_binding)
        _bound(root, raw["configuration"])
        for producer in raw["producers"]:
            for ref in producer["sources"]:
                _bound(root, ref)
        packages = []
        for member in raw["members"]:
            for ref in (*member["sources"], member["descriptor"], member["derivation"]["source"]):
                if ref is not None:
                    _bound(root, ref)
            # The outer inventory digest binds the transitive references, whose
            # actual bytes must still match at the projection/publication boundary.
            package = _package(root, member)
            if package is not None:
                packages.append({"member": member["id"], "descriptor": member["descriptor"],
                                 "sources": _package_sources(package)})
        session = _ACTIVE_SESSION.get()
        if session is not None and session.root == root:
            if session.bindings is None:
                session.bindings = source_bindings._new_session(root)
            proj_refs = source_bindings._references(session.bindings, "projection")
        else:
            proj_refs = source_bindings.references(root, "projection")
        return {"input": input_binding, "roster": roster_binding,
                "projection_producers": proj_refs,
                "member_producers": raw["producers"], "configuration": raw["configuration"],
                "package_sources": packages}


def _manifest(raw: dict[str, Any]) -> dict[str, object]:
    order = raw["startup"]["order"]
    return {"units": order, "order": list(range(len(order))),
            "edges": [sum(1 << order.index(edge["requires"]) for edge in raw["supervisor"]["authority"]
                          if edge["member"] == member) for member in order],
            "policy": raw["supervisor"]["policy"]}


def _manifest_c(binding: dict[str, object], manifest: dict[str, Any]) -> bytes:
    policy = manifest["policy"]
    def numbers(items: list[int]) -> str:
        return "{" + ", ".join(str(item) for item in items) + "}"
    arrays = ", \\\n    ".join(numbers(items) for items in
                               (manifest["order"], manifest["edges"], policy["threshold"],
                                policy["clear_threshold"], policy["respond"]))
    trailer = (f"{policy['min_dwell']}, {policy['max_interventions']}, {policy['escalation']}, "
               f"{len(policy['backoff'])}, {numbers(policy['backoff'])}, {policy['ceiling']}, "
               f"{policy['boot_bound']}, {policy['restart_members']}")
    return ("// SPDX-License-Identifier: Apache-2.0\n"
            "// Generated by composer project; admission and target qualification remain open.\n"
            f"// Binding SHA-256: {digest(composer.canonical_bytes(binding))}\n"
            "#define VOS_M8A_SUPERVISOR_MANIFEST_INIT { \\\n"
            f"    {len(manifest['units'])}, {arrays}, \\\n    {trailer} \\\n}}\n\n"
            "#ifndef VOS_SUPERVISOR_MANIFEST_NO_GLOBAL\n"
            '#include "vos_supervisor.h"\n\n'
            "const struct vos_supervisor_manifest vos_m8a_supervisor_manifest = VOS_M8A_SUPERVISOR_MANIFEST_INIT;\n"
            "#endif\n").encode()


def _projections(root: Path, raw: dict[str, Any], input_binding: dict[str, str],
                 roster: boot.Roster, roster_binding: dict[str, str]) -> dict[str, bytes]:
    def envelope(kind: str, payload: object) -> bytes:
        return composer.canonical_bytes({"schema_version": 1, "kind": kind, "binding": binding,
                                         "production_admission": False, "payload": payload})
    manifest = _manifest(raw)
    with _session_scope(root):
        with _checked_scope():
            packages = [_package(root, member) for member in raw["members"]]
        graph = _graph(root, raw, roster)
        binding = _binding(root, raw, input_binding, roster_binding)
    image = [m for m in raw["members"] if roster.by_id()[m["id"]].kind == "image"]
    runtime = [m for m in raw["members"] if roster.by_id()[m["id"]].kind != "offline"]
    return {"manifest.json": envelope("supervisor-manifest", manifest),
            "manifest.c": _manifest_c(binding, manifest),
            "graph-input.json": envelope("typed-handler-graph-input", {
                "document": None if graph is None else composer.document(graph.source),
                "descriptor_slots": [{"member": m["id"], "package_id": m["package_id"],
                                      "source": m["descriptor"], "package": package}
                                     for m, package in zip(raw["members"], packages, strict=True)]}),
            "recipe-members.json": envelope("image-recipe-members", {
                "name": raw["name"], "roster": boot.CONTRACT,
                "configuration": raw["configuration"], "tohost": raw["tohost"],
                "graph_placement": raw["graph_placement"], "inst_limit": raw["inst_limit"],
                "manifest_base": raw.get("manifest_base"),
                "members": [{**m, "status": roster.by_id()[m["id"]].status} for m in image]}),
            "admission-request.json": envelope("production-admission-request-skeleton", {
                "image_slot": "main-die-image", "image_sha256": None, "graph_sha256": None,
                "build_record": None, "members": [{"member": m["id"], "package_id": m["package_id"],
                    "artifact_slot": m["artifact_slot"], "tier": m["admission_tier"],
                    "derivation": m["derivation"], "certificate": None} for m in runtime]})}


def projections(root: Path, source: str = EXAMPLE) -> dict[str, bytes]:
    """Emit the immutable manifest and skeletons without invented target products."""
    with _session_scope(root):
        raw, input_binding, roster, roster_binding = _load(root, source)
        return _projections(root, raw, input_binding, roster, roster_binding)


def emit(root: Path, source: str, output: str) -> dict[str, str]:
    """Write only the documented production projections or an ignored out/ directory."""
    with _session_scope(root) as session:
        destination = _path(root, output)
        if output != GENERATED and not destination.is_relative_to((root / "out").resolve()):
            raise CompositionError("projection output belongs under out/ or tools/composer/generated")
        raw, input_binding, roster, roster_binding = _load(root, source)
        outputs = _projections(root, raw, input_binding, roster, roster_binding)
        if session.bindings is None:
            session.bindings = source_bindings._new_session(root)
        proj_sources = source_bindings._sources("projection", session.bindings)
        sources = {source, boot.CONTRACT, *proj_sources,
                   raw["configuration"]["path"]}
        for producer in raw["producers"]:
            sources.update(ref["path"] for ref in producer["sources"])
        with _checked_scope():
            for member in raw["members"]:
                sources.update(ref["path"] for ref in
                               (*member["sources"], member["descriptor"], member["derivation"]["source"])
                               if ref is not None)
                package = _package(root, member)
                if package is not None:
                    sources.update(ref["path"] for ref in _package_sources(package))
        protected = {_path(root, path) for path in sources}
    targets: dict[str, Path] = {}
    protected_ids: set[tuple[int, int]] | None = None
    # Preflight every leaf before writing anything: a later collision must not
    # destroy an earlier useful projection or one of the consumed source files.
    for name in outputs:
        try:
            target = _path(root, f"{output}/{name}")
        except CompositionError as error:
            raise CompositionError(f"projection output escapes its directory: {name}") from error
        if not target.is_relative_to(destination):
            raise CompositionError(f"projection output escapes its directory: {name}")
        if target in protected:
            raise CompositionError(f"projection output would overwrite a composition source: {name}")
        try:
            target_stat = target.stat()
        except FileNotFoundError:
            target_stat = None
        if target_stat is not None:
            if protected_ids is None:
                protected_ids = {(s.st_dev, s.st_ino) for p in protected for s in (p.stat(),)}
            if (target_stat.st_dev, target_stat.st_ino) in protected_ids:
                raise CompositionError(f"projection output would overwrite a composition source: {name}")
        if target in targets.values() or (target_stat is not None and any(
                path.exists() and target.samefile(path) for path in targets.values())):
            raise CompositionError(f"projection outputs share a file: {name}")
        targets[name] = target
    destination.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        targets[name].write_bytes(data)
    return {name: digest(data) for name, data in outputs.items()}


def check(root: Path, source: str = EXAMPLE, output: str = GENERATED) -> None:
    """Regenerate rather than trusting a projection's self-reported binding."""
    destination = _path(root, output)
    for name, data in projections(root, source).items():
        if (destination / name).read_bytes() != data:
            raise CompositionError(f"stale generated projection: {name}")


def _distinct_artifacts(root: Path, artifacts: dict[str, dict[str, str]]) -> None:
    """Distinct paths can still name the same physical product through hardlinks."""
    paths = [_path(root, ref["path"]) for ref in artifacts.values()]
    for index, path in enumerate(paths):
        if any(path == other or path.samefile(other) for other in paths[:index]):
            raise CompositionError("build record: runtime members share a substituted artifact")


def _image_attachments(root: Path, image: dict[str, str], graph: bytes, raw: dict[str, Any]) -> None:
    """Join the regenerated graph and any declared manifest to physical image bytes."""
    placement = raw["graph_placement"]
    if placement is None:
        raise CompositionError("build record: unresolved graph placement")
    snapshot = _path(root, image["path"]).read_bytes()
    if digest(snapshot) != image["sha256"]:
        raise CompositionError(f"stale source binding: {image['path']}")
    try:
        section = elf_image.read_only_section(snapshot, ".handler_graph")
    except ValueError as error:
        raise CompositionError(f"build record: graph/image binding: {error}") from error
    if section.addr != int(placement["base"], 16):
        raise CompositionError("build record: graph/image binding: graph address differs from placement")
    if section.data != graph:
        raise CompositionError("build record: graph/image binding: embedded graph bytes differ")
    if len(section.data) > placement["bytes"]:
        raise CompositionError("build record: graph/image binding: graph exceeds reserved extent")
    if raw.get("manifest_base") is not None:
        try:
            manifest = elf_image.read_only_section(snapshot, supervisor_manifest.SECTION)
        except ValueError as error:
            raise CompositionError(f"build record: manifest/image binding: {error}") from error
        if (manifest.addr != int(raw["manifest_base"], 16)
                or manifest.data != supervisor_manifest.slot_bytes(_manifest(raw))):
            raise CompositionError("build record: supervisor manifest address, policy or padding differs")


def _build_inputs(root: Path, source: str, outputs: dict[str, bytes],
                  artifacts: dict[str, dict[str, str]], graph: bytes,
                  ) -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    raw, input_binding, roster, roster_binding = _load(root, source)
    if outputs != _projections(root, raw, input_binding, roster, roster_binding):
        raise CompositionError("build record: stale projection bindings")
    composed = _graph(root, raw, roster)
    if composed is None or composed.data != graph:
        raise CompositionError("build record: stale or missing graph binding")
    slots = {m["artifact_slot"] for m in raw["members"] if roster.by_id()[m["id"]].kind != "offline"}
    if not isinstance(artifacts, dict):
        raise CompositionError("build record: malformed artifact map: expected an object")
    if set(artifacts) != slots:
        raise CompositionError("build record: artifact slots differ from the runtime roster")
    with _checked_scope():
        for ref in artifacts.values():
            _bound(root, ref)
    _distinct_artifacts(root, artifacts)
    return raw, input_binding, roster_binding


def build_record(root: Path, source: str, outputs: dict[str, bytes],
                 artifacts: dict[str, dict[str, str]], image: dict[str, str], graph: bytes) -> dict[str, object]:
    """Resolve produced artifact slots separately; this is byte binding, not admission."""
    with _session_scope(root):
        raw, input_binding, roster_binding = _build_inputs(root, source, outputs, artifacts, graph)
        _bound(root, image)
        _image_attachments(root, image, graph, raw)
        binding = _binding(root, raw, input_binding, roster_binding)
        # Produced bytes can drift while source bindings are constructed. Recheck
        # their declared identities at this publication boundary as well.
        with _checked_scope():
            for ref in [*artifacts.values(), image]:
                _bound(root, ref)
        _distinct_artifacts(root, artifacts)
        return {"schema_version": 1, "kind": "production-composition-build-bindings",
                "binding": binding, "production_admission": False,
                "projections": {name: digest(data) for name, data in outputs.items()},
                "artifacts": artifacts, "image": image, "graph_sha256": digest(graph)}


def validate_build_record(root: Path, source: str, record: object,
                          outputs: dict[str, bytes], graph: bytes, image: dict[str, str]) -> None:
    if (not isinstance(record, dict) or set(record) != {
            "schema_version", "kind", "binding", "production_admission", "projections",
            "artifacts", "image", "graph_sha256"}):
        raise CompositionError("build record: malformed record: expected the closed binding object")
    record = cast("dict[str, Any]", record)
    if record.get("image") != image:
        raise CompositionError("build record: stale image binding")
    try:
        expected = build_record(root, source, outputs, record["artifacts"], image, graph)
    except (KeyError, TypeError) as error:
        raise CompositionError("build record: malformed record") from error
    try:
        actual = composer.canonical_bytes(record)
    except (TypeError, ValueError) as error:
        raise CompositionError("build record: malformed record") from error
    # Python equality aliases booleans, integers and floats. The generated JSON
    # record must retain the exact types at its version and admission boundaries.
    if actual != composer.canonical_bytes(expected):
        raise CompositionError("build record: substituted binding or derivation reference")


def _verify_installed_symbols(snapshot: bytes, loads: elf_image.FixedElfLoads,
                              expected: list[tuple[str, str, int, int]]) -> None:
    """Bind the declared symbols to the exact sections and physical load bytes."""
    try:
        sections, names, symbols = package_artifacts._elf_symbols(snapshot)
    except package_artifacts.PackageError as error:
        raise CompositionError(f"installed layout: {error}") from error
    by_base = {segment.address: segment for segment in loads.segments}
    for symbol, section_name, address, flags in expected:
        section_label = section_name.encode() + b"\0"
        homes = [(index, section) for index, section in enumerate(sections)
                 if names.startswith(section_label, section[0])]
        if len(homes) != 1:
            raise CompositionError(f"installed layout: missing or ambiguous section {section_name}")
        (index, section), = homes
        load = by_base[address]
        if (section[1] != elf_image.SHT_PROGBITS or section[2] != flags
                or section[3] != address or section[5] != len(load.data)
                or not snapshot.startswith(load.data, section[4])):
            raise CompositionError(f"installed layout: section {section_name} differs from its physical load")
        definitions = [(info, at, value) for name, info, at, value in symbols if name == symbol.encode()]
        if len(definitions) != 1:
            raise CompositionError(f"installed layout: missing or ambiguous symbol {symbol}")
        (info, at, value), = definitions
        if info & 15 not in (0, 1, 2, 5) or at != index or value != address:
            raise CompositionError(f"installed layout: symbol {symbol} differs from its declared entry or window")


def inspect_installed_layout(root: Path, source: str, record: object,
                             outputs: dict[str, bytes], graph: bytes,
                             image: dict[str, str]) -> dict[str, object]:
    """Inventory fully placed boot-image loads against the checked recipe's reservations.

    This is the in-tree boot writer's one-load-per-region layout, not a check
    that the producer files implement these loads or that the image is admitted.
    """
    validate_build_record(root, source, record, outputs, graph, image)
    checked = cast("dict[str, Any]", record)
    recipe = json.loads(outputs["recipe-members.json"])["payload"]
    snapshot = _path(root, image["path"]).read_bytes()
    if digest(snapshot) != image["sha256"]:
        raise CompositionError(f"stale source binding: {image['path']}")
    inventory = _layout_inventory(snapshot, recipe, checked["artifacts"])
    # Recheck that the physical snapshot and all build inputs remain bound when
    # reporting the inventory, without changing the saved build record.
    validate_build_record(root, source, record, outputs, graph, image)
    return {"schema_version": 1, "kind": "installed-layout-observation",
            "image": image, "build_record_sha256": digest(composer.canonical_bytes(record)),
            **inventory, "production_admission": False, "final_target_acceptance": False}


def _layout_inventory(snapshot: bytes, recipe: dict[str, Any],
                      artifacts: dict[str, dict[str, str]]) -> dict[str, object]:
    """Check one immutable ELF snapshot against the already validated recipe."""
    try:
        loads = elf_image.read_fixed_loads(snapshot, allow_empty_loads=True)
    except ValueError as error:
        raise CompositionError(f"installed layout: {error}") from error

    # Reservations are already disjoint and configuration-bounded by the
    # checked projections. A nonempty load has exactly one reserved home.
    reservations: dict[int, tuple[str, int, int, bool]] = {}
    members: list[dict[str, Any]] = []
    expected_symbols: list[tuple[str, str, int, int]] = []
    for member in recipe["members"]:
        name = member["id"]
        placement = member["placement"]
        if placement is None or member["entry"] is None:
            raise CompositionError(f"installed layout: unresolved {name} placement or entry")
        entry = int(placement["text_base"], 16)
        entry_symbol = f"{name}.{member['entry']}"
        expected_symbols.append((entry_symbol, f".text.{name}", entry,
                                 elf_image.SHF_ALLOC | elf_image.SHF_EXECINSTR))
        members.append({"member": name, "artifact": artifacts[member["artifact_slot"]],
                        "declared_entry": entry, "entry_symbol": entry_symbol})
        for kind, flags in (("text", elf_image.PF_R | elf_image.PF_X),
                            ("data", elf_image.PF_R | elf_image.PF_W)):
            base = int(placement[f"{kind}_base"], 16)
            reservations[base] = (f"{name} {kind}", placement[f"{kind}_bytes"], flags, kind == "text")
    if recipe["tohost"] is None:
        raise CompositionError("installed layout: unresolved tohost placement")
    tohost = int(recipe["tohost"], 16)
    expected_symbols.append(("tohost", ".htif", tohost, elf_image.SHF_ALLOC | elf_image.SHF_WRITE))
    graph_placement = recipe["graph_placement"]
    graph_base = int(graph_placement["base"], 16)
    reservations[tohost] = ("tohost", boot.HTIF_BYTES, elf_image.PF_R | elf_image.PF_W, True)
    reservations[graph_base] = ("handler graph", graph_placement["bytes"], elf_image.PF_R, True)
    if recipe["manifest_base"] is not None:
        manifest_base = int(recipe["manifest_base"], 16)
        reservations[manifest_base] = ("supervisor manifest", supervisor_manifest.SLOT, elf_image.PF_R, True)
        expected_symbols.append((supervisor_manifest.SYMBOL, supervisor_manifest.SECTION, manifest_base,
                                 elf_image.SHF_ALLOC))
    if loads.entry != members[0]["declared_entry"]:
        raise CompositionError("installed layout: ELF entry differs from the first member")

    observed: dict[int, dict[str, object]] = {}
    for segment in loads.segments:
        if segment.address not in reservations:
            raise CompositionError(f"installed layout: no reserved load start at {segment.address:#x}")
        name, size, flags, _required = reservations[segment.address]
        if segment.flags != flags or len(segment.data) > size:
            raise CompositionError(f"installed layout: incompatible load extent or permissions for {name}")
        if name == "tohost" and len(segment.data) != size:
            raise CompositionError("installed layout: tohost does not cover its doubleword")
        observed[segment.address] = {"bytes": len(segment.data), "sha256": digest(segment.data)}

    inventory: list[dict[str, object]] = []
    for base, (name, size, flags, required) in reservations.items():
        if required and base not in observed:
            raise CompositionError(f"installed layout: missing required load for {name}")
        inventory.append({"name": name, "base": base, "reserved_bytes": size,
                          "flags": flags, "loaded": observed.get(base)})
    _verify_installed_symbols(snapshot, loads, expected_symbols)
    return {"entry": loads.entry, "tohost": tohost, "members": members, "reservations": inventory}


@dataclass
class _Product:
    name: str
    artifact: dict[str, str]
    entry: int
    imports: dict[str, int]
    sections: list[elf_image.Section]
    symbols: dict[str, tuple[str, int]]


def _assemble_products(root: Path, recipe: dict[str, Any],
                       artifacts: dict[str, dict[str, str]]) -> Generator[_Product]:
    """Resolve entry imports and consume exactly the digest-bound source snapshots."""
    for member in recipe["members"]:
        if member["placement"] is None or member["entry"] is None:
            raise CompositionError(f"installed assembly: unresolved {member['id']} placement or entry")
    if recipe["tohost"] is None:
        raise CompositionError("installed assembly: unresolved tohost placement")
    entries = {member["id"]: int(member["placement"]["text_base"], 16)
               for member in recipe["members"]}
    for member in recipe["members"]:
        name = member["id"]
        artifact = artifacts[member["artifact_slot"]]
        data = _path(root, artifact["path"]).read_bytes()
        if digest(data) != artifact["sha256"]:
            raise CompositionError(f"stale source binding: {artifact['path']}")
        placement = member["placement"]
        resolved = {"tohost": int(recipe["tohost"], 16),
                    **{symbol: entries[target] for symbol, target in member["imports"].items()}}
        if recipe["manifest_base"] is not None and name in ("kernel", "supervisor"):
            resolved[supervisor_manifest.SYMBOL] = int(recipe["manifest_base"], 16)
        try:
            unit = asm.Assembler(data.decode("utf-8"), artifact["path"],
                                 text_base=entries[name], data_base=int(placement["data_base"], 16),
                                 externals=resolved)
            sections, symbols, entry = unit.assemble()
        except (UnicodeError, asm.AsmError, ValueError, ArithmeticError) as error:
            raise CompositionError(f"installed assembly: {name}: {error}") from error
        if symbols.get("_start") != (".text", entries[name]) or entry != entries[name]:
            raise CompositionError(f"installed assembly: {name}: _start must name the first text byte")
        for kind, section in zip(("text", "data"), sections, strict=True):
            if len(section.data) > placement[f"{kind}_bytes"]:
                raise CompositionError(f"installed assembly: {name} {kind} exceeds its reservation")
        yield _Product(name, artifact, entry, resolved, sections, symbols)


def assembly_image(root: Path, source: str, outputs: dict[str, bytes], graph: bytes,
                   artifacts: dict[str, dict[str, str]]) -> bytes:
    """Construct the physical ELF for a fully declared assembly composition."""
    with _session_scope(root):
        _build_inputs(root, source, outputs, artifacts, graph)
    recipe = json.loads(outputs["recipe-members.json"])["payload"]
    if recipe["manifest_base"] is None or recipe["graph_placement"] is None:
        raise CompositionError("assembly image: unresolved manifest or graph placement")
    sections: list[elf_image.Section] = []
    symbols: dict[str, tuple[str, int]] = {}
    for product in _assemble_products(root, recipe, artifacts):
        sections.extend(replace(region, name=f"{region.name}.{product.name}") for region in product.sections)
        for name, (section, address) in product.symbols.items():
            symbols[f"{product.name}.{name}"] = (f"{section}.{product.name}", address)
    manifest = supervisor_manifest.slot_bytes(json.loads(outputs["manifest.json"])["payload"])
    for symbol, attachment in (
            ("tohost", elf_image.Section(".htif", int(recipe["tohost"], 16),
                                         bytearray(boot.HTIF_BYTES), writable=True)),
            ("handler_graph", elf_image.Section(".handler_graph", int(recipe["graph_placement"]["base"], 16),
                                                bytearray(graph))),
            (supervisor_manifest.SYMBOL, elf_image.Section(supervisor_manifest.SECTION,
                                                          int(recipe["manifest_base"], 16), bytearray(manifest)))):
        sections.append(attachment)
        symbols[symbol] = (attachment.name, attachment.addr)
    entry = int(recipe["members"][0]["placement"]["text_base"], 16)
    blob = elf_image.elf_bytes(sections, symbols, entry)
    _layout_inventory(blob, recipe, artifacts)
    return blob


def inspect_installed_assembly(root: Path, source: str, record: object,
                               outputs: dict[str, bytes], graph: bytes,
                               image: dict[str, str]) -> dict[str, object]:
    """Reassemble the bound products using the recipe, then compare physical loads.

    The selected route is [the in-tree assembler](../../docs/implementation/contracts/boot-roster.md#4-the-image-recipe).
    This is a byte comparison, not an independent instruction encoder, source
    correspondence proof or final roster verdict.
    """
    layout = inspect_installed_layout(root, source, record, outputs, graph, image)
    checked = cast("dict[str, Any]", record)
    recipe = json.loads(outputs["recipe-members.json"])["payload"]
    snapshot = _path(root, image["path"]).read_bytes()
    if digest(snapshot) != image["sha256"]:
        raise CompositionError(f"stale source binding: {image['path']}")
    loads = elf_image.read_fixed_loads(snapshot, allow_empty_loads=True)
    loaded = {segment.address: segment.data for segment in loads.segments}
    comparisons: list[dict[str, object]] = []
    for product in _assemble_products(root, recipe, checked["artifacts"]):
        regions: dict[str, object] = {}
        for kind, section in zip(("text", "data"), product.sections, strict=True):
            expected = bytes(section.data)
            if expected != loaded.get(section.addr, b""):
                raise CompositionError(f"installed assembly: {product.name} {kind} bytes differ from physical load")
            regions[kind] = {"base": section.addr, "bytes": len(expected),
                             "sha256": digest(expected)}
        comparisons.append({"member": product.name, "artifact": product.artifact, "entry": product.entry,
                            "resolved_imports": product.imports, **regions})
    # Check input identities again after all product bytes were consumed. The
    # report does not claim that these host reads form an atomic snapshot.
    validate_build_record(root, source, record, outputs, graph, image)
    return {**layout, "kind": "installed-assembly-observation", "assembly": comparisons}


def require_production(root: Path, source: str = EXAMPLE) -> None:
    raw = load(root, source)
    blocked = boot.load_roster(root, boot.CONTRACT).blocking()
    if blocked:
        raise CompositionError("production promotion refused: " + "; ".join(
            f"{m.id} is {m.status} (owner {m.owner})" for m in blocked))
    # This checkpoint has no actual derivation checker, even when all slots are filled.
    raise CompositionError(f"{raw['name']}: independent production admission remains open")
