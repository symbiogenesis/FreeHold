# SPDX-License-Identifier: Apache-2.0
"""Check the native confirmation's transitive, field-level access boundary.

Only the direct-call, single-assignment pointer fragment of the
[trusted handoff](../../components/trusted-screen/src/raster_export.c)
is supported. Index bounds and control flow are separate judgments.
"""

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import TypedDict, cast

from tests.harness import Case, ensure
from tests.test_raster_export import COMPONENT
from vos.jsonutil import unique_object


class Node(TypedDict, total=False):
    id: str
    kind: str
    type: dict[str, str]
    name: str
    opcode: str
    castKind: str
    inner: list[Node]
    referencedDecl: Node
    storageClass: str


@dataclass
class Summary:
    reads: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    calls: set[tuple[str, tuple[str, ...]]] = field(default_factory=set)


def _pointer(node: Node) -> bool:
    return "*" in node["type"]["qualType"]


def _path(node: Node, aliases: dict[str, str]) -> str:
    """Resolve pointer and array arguments through immutable local aliases."""
    kind = node["kind"]
    if kind == "DeclRefExpr":
        identity = node["referencedDecl"]["id"]
        ensure(identity in aliases, "unresolved raster pointer")
        return aliases[identity]
    base = node["inner"][0]
    if kind == "MemberExpr":
        return _path(base, aliases) + "." + node["name"]
    if kind == "ArraySubscriptExpr":
        return _path(base, aliases) + "[*]"
    if ((kind == "UnaryOperator" and node["opcode"] in {"&", "*"}) or
            (kind == "ImplicitCastExpr" and node["castKind"] in {
                "NoOp", "LValueToRValue", "ArrayToPointerDecay"})):
        return _path(base, aliases)
    raise AssertionError(f"unsupported raster address: {kind}")


def _visit(functions: dict[str, Node], name: str, bindings: tuple[str, ...],
           stack: tuple[str, ...], summary: Summary) -> None:
    ensure(name in functions and name not in stack, f"external or recursive raster call: {name}")
    *params, body = functions[name]["inner"]
    ensure(all(p["kind"] == "ParmVarDecl" for p in params), "unknown function declaration")
    local = {p["id"] for p in params}
    aliases = dict(zip((p["id"] for p in params if _pointer(p)), bindings, strict=True))

    def access(node: Node, *, write: bool) -> None:
        if node["kind"] == "DeclRefExpr":
            identity = node["referencedDecl"]["id"]
            ensure(identity in local, "nonlocal raster state")
            ensure(not (write and identity in aliases), "mutable raster pointer")
        elif node["kind"] != "CompoundLiteralExpr":
            (summary.writes if write else summary.reads).add(_path(node, aliases))

    def walk(node: Node) -> None:
        if not node:  # Absent optional loop clause.
            return
        kind = node["kind"]
        ensure("array_filler" not in node, "unmodeled aggregate initializer")
        children = node.get("inner", [])
        if kind == "VarDecl":
            ensure("storageClass" not in node, "persistent raster local")
            local.add(node["id"])
            if _pointer(node):
                init, = children
                aliases[node["id"]] = _path(init, aliases)
        elif kind == "DeclRefExpr":
            ensure(node["referencedDecl"]["id"] in local, "nonlocal raster state")
        elif kind == "CallExpr":
            callee, *args = children
            ensure(callee.get("castKind") == "FunctionToPointerDecay", "indirect raster call")
            direct, = callee["inner"]
            ref = direct["referencedDecl"]
            ensure(ref["kind"] == "FunctionDecl", "indirect raster call")
            targets = tuple(_path(a, aliases) for a in args if _pointer(a))
            summary.calls.add((ref["name"], targets))
            _visit(functions, ref["name"], targets, (*stack, name), summary)
            children = args
        elif kind in {"ImplicitCastExpr", "CStyleCastExpr"}:
            cast = node["castKind"]
            ensure(cast in {"LValueToRValue", "IntegralCast", "IntegralToBoolean",
                            "NoOp", "ArrayToPointerDecay"}, f"unsupported raster cast: {cast}")
            if cast == "LValueToRValue":
                access(children[0], write=False)
        elif kind in {"BinaryOperator", "UnaryOperator", "CompoundAssignOperator"}:
            op = node["opcode"]
            ensure(op in {"=", "+=", "|=", "++", "!", "&", "*", "&&", "||", "^",
                          "+", "!=", "==", "<", "<=", ">", ">="}, f"unsupported raster op: {op}")
            if op in {"+=", "|=", "++"}:
                access(children[0], write=False)
            if op in {"=", "+=", "|=", "++"}:
                access(children[0], write=True)
        else:
            ensure(kind in {"ArraySubscriptExpr", "MemberExpr", "CompoundLiteralExpr",
                            "CompoundStmt", "DeclStmt", "ForStmt", "IfStmt", "ReturnStmt",
                            "IntegerLiteral", "ImplicitValueInitExpr", "InitListExpr"},
                   f"unsupported raster expression: {kind}")
        for child in children:
            walk(child)

    walk(body)


def _summary(source: str) -> Summary:
    clang = shutil.which("clang")
    if clang is None:
        raise RuntimeError("raster source inspection requires Clang")
    run = subprocess.run([clang, "-x", "c", "-std=c17", "-Werror", "-fsyntax-only",
                          f"-I{COMPONENT / 'include'}", "-Xclang", "-ast-dump=json", "-"],
                         input=source, capture_output=True, text=True, timeout=30, check=False)
    ensure(run.returncode == 0, f"raster source did not elaborate: {run.stderr}")
    unit = cast(Node, json.loads(run.stdout, object_pairs_hook=unique_object))
    functions = {n["name"]: n for n in unit["inner"] if n["kind"] == "FunctionDecl"
                 and n.get("inner", []) and n["inner"][-1]["kind"] == "CompoundStmt"}
    result = Summary()
    _visit(functions, "vos_raster_confirm",
           ("service", "queue", "approved", "live", "endpoint"), (), result)
    return result


def _expected() -> Summary:
    """Map the logical objects to the allowed C fields and helper targets."""
    frozen = "service.frozen"
    binding = frozen + ".binding"
    comparisons = {(binding, "approved.binding"), (binding, "live"),
                   ("endpoint.authority", "live")}
    result = Summary(
        reads={"service.pending", "queue.generation", "endpoint.capacity", "endpoint.output"},
        writes={"service.pending", "service", "endpoint.output[*]"},
        calls={("vos_raster_cancel", ("service",)), ("dimensions", ()),
               ("encode", (frozen + ".pixels", "endpoint.output"))},
    )
    for obj in (frozen, "approved"):
        result.reads.update(obj + ".pixels." + member for member in ("width", "height", "rgb[*]"))
    for a, b in comparisons:
        result.calls.add(("same_binding", (a, b)))
        result.calls.add(("same_request", (a + ".request", b + ".request")))
        for obj in (a, b):
            result.reads.update(obj + "." + member for member in (
                "request.handle.generation", "request.handle.serial", "request.principal",
                "request.request_id", "session", "snapshot", "recipient", "destination", "ceiling"))
    return result


def _effects() -> None:
    code = (COMPONENT / "src/raster_export.c").read_text(encoding="utf-8")
    expected = _expected()
    actual = _summary(code)
    ensure(actual == expected, f"changed raster effects: {actual!r}")
    # Same callee names, different authority or hidden access.
    rebound = _summary(code.replace("same_binding(&endpoint->authority, live)",
                                    "same_binding(live, live)"))
    ensure(rebound.calls != expected.calls and rebound.writes == expected.writes,
           "rebound endpoint resolution went unnoticed")
    readback = _summary(code.replace("out[2] = 2;", "out[2] = out[0] + 2;"))
    ensure(readback.reads - expected.reads == {"endpoint.output[*]"}
           and readback.calls == expected.calls, "encoder read outside the frozen preview")
    controls = (
        ("nonlocal raster state",
         "static int hidden;\n" + code.replace("out[2] = 2;", "out[2] = 2 + hidden;")),
        ("mutable raster pointer",
         code.replace("const bool pending =", "pixels = &approved->pixels; const bool pending =")),
    )
    for expected_error, changed in controls:
        try:
            _summary(changed)
        except AssertionError as exc:
            ensure(str(exc) == expected_error, f"unexpected access finding: {exc}")
        else:
            raise AssertionError(f"missed {expected_error}")


def cases() -> list[Case]:
    return [Case("transitive native raster helper effects", _effects, lane="guest")]
