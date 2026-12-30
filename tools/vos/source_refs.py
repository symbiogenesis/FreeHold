# SPDX-License-Identifier: Apache-2.0
"""Checked Markdown references in live source comments and Python docstrings.

File paths are relative to the source carrying the reference. Fragments select
Markdown headings/anchors or declarations in Python, Gallina and Sail. Python
targets are read with the AST, never imported; Gallina uses the existing source
name reader and Sail uses the compiler bundle with its complete source identity.
This is navigation validation, not proof, compilation or behavioral acceptance.
"""

import ast
import io
import re
import textwrap
import tokenize
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, override
from urllib.parse import unquote, urlsplit

from vos import proofcites, prooflex, sailbundle

if TYPE_CHECKING:
    from markdown_it import MarkdownIt

    from vos.corpus import Corpus

SUFFIXES = frozenset({".py", ".v", ".sail", ".c", ".h", ".cc", ".cpp", ".hpp",
                      ".sv", ".svh"})
_HISTORICAL = "docs/implementation/retained-evidence/"
_QUOTES = re.compile(r"(?i)^[rub]*(\"\"\"|'''|\"|')")
_C_TOKEN = re.compile(r'"(?:\\[\s\S]|[^"\\])*"|//(?:\\\r?\n|[^\r\n])*|/\*|\*/')
_C_CHAR = re.compile(r"'(?:\\[^\r\n]|[^'\\\r\n])*'")
_CPP_RAW = r'(?:u8|u|U|L)?R"(?P<raw_delimiter>[^\s()\\]{0,16})\('
_BLOCK_TOKEN = re.compile(r"/\*|\*/")


@dataclass(frozen=True)
class Reference:
    line: int
    target: str


@dataclass(frozen=True)
class _Prose:
    text: str
    lines: range | tuple[int, ...]


def is_source(rel: str) -> bool:
    """Historical snapshots retain their original links; indexed live kinds grow."""
    return not rel.startswith(_HISTORICAL) and PurePosixPath(rel).suffix in SUFFIXES


def _normal(text: str) -> str:
    """Remove comment margins while retaining physical source line numbers."""
    lines = text.split("\n")
    if not lines:
        return text
    lines[0] = lines[0].lstrip()
    if len(lines) > 1:
        lines[1:] = textwrap.dedent("\n".join(lines[1:])).split("\n")
    return "\n".join(lines)


def _docstring(tokens: list[tokenize.TokenInfo], value: str, fallback: int) -> _Prose:
    """Read the whole runtime string, retaining physical origins for its lines.

    Literal decoding is Python's, never execution. Escaped literals use the actual
    token's start line where decoded line breaks have no physical source counterpart.
    """
    chunks: list[str] = []
    origins: list[int] = []
    for token in tokens:
        decoded = ast.literal_eval(token.string)
        if not isinstance(decoded, str):
            raise TypeError("Python docstring literal does not decode to text")
        match = _QUOTES.match(token.string)
        if match is None:
            raise ValueError("Python docstring literal has no recognized quote")
        quote = match.group(1)
        body = token.string[match.end():-len(quote)]
        raw = "r" in token.string[:match.start(1)].lower()
        physical = token.start[0]
        for char in decoded:
            origins.append(physical)
            if char == "\n" and (raw or "\\" not in body):
                physical += 1
        chunks.append(decoded)
    if "".join(chunks) != value:
        raise ValueError("Python docstring literals disagree with the AST value")
    starts = [0, *(match.end() for match in re.finditer("\n", value))]
    lines = tuple(origins[min(at, len(origins) - 1)] if origins else fallback for at in starts)
    return _Prose(_normal(value), lines)


_LINK_SYNTAX = re.compile(
    r"\][ \t\r\n]*(?:\(|\[|:)|<[A-Za-z][A-Za-z0-9+.-]*:|<[^>\s]+@[^>\s]+>",
)


def _has_link_syntax(text: str) -> bool:
    """Quick prefilter: CommonMark links/images/ref-defs/autolinks require link syntax."""
    return _LINK_SYNTAX.search(text) is not None


_SCOPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _statements(tree: ast.Module) -> Iterator[tuple[str, ast.stmt]]:
    """Walk statement blocks with the lexical prefix shared by names and docstrings."""
    blocks: list[tuple[str, list[ast.stmt]]] = [("", tree.body)]
    while blocks:
        prefix, body = blocks.pop()
        for stmt in body:
            yield prefix, stmt
            if isinstance(stmt, _SCOPES):
                blocks.append((prefix + stmt.name + ".", stmt.body))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                blocks.append((prefix, stmt.body))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.If)):
                blocks.append((prefix, stmt.body))
                if stmt.orelse:
                    blocks.append((prefix, stmt.orelse))
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                blocks.append((prefix, stmt.body))
                blocks.extend((prefix, handler.body) for handler in stmt.handlers)
                if stmt.orelse:
                    blocks.append((prefix, stmt.orelse))
                if stmt.finalbody:
                    blocks.append((prefix, stmt.finalbody))
            elif isinstance(stmt, ast.Match):
                blocks.extend((prefix, case.body) for case in stmt.cases)


def _iter_docstring_owners(tree: ast.Module) -> Iterator[ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]:
    yield tree
    for _, node in _statements(tree):
        if isinstance(node, _SCOPES):
            yield node


def _python(text: str, *, only_candidates: bool = False) -> Iterator[_Prose]:
    tree = ast.parse(text)
    docstrings: list[tuple[tuple[int, int], tuple[int, int], str, list[tokenize.TokenInfo]]] = []
    for node in _iter_docstring_owners(tree):
        if (node.body and isinstance(first := node.body[0], ast.Expr)
                and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)):
            if first.value.end_lineno is None or first.value.end_col_offset is None:
                raise ValueError("Python docstring has no complete source span")
            if only_candidates and not _has_link_syntax(first.value.value):
                continue
            docstrings.append(((first.value.lineno, first.value.col_offset),
                               (first.value.end_lineno, first.value.end_col_offset), first.value.value, []))
    source_lines = text.split("\n")
    if only_candidates and not docstrings and not any(
        (at := line.find("#")) >= 0 and _has_link_syntax(line[at + 1:])
        for line in source_lines
    ):
        return
    # A single projected comment document allows reference definitions on adjacent
    # comment lines. Non-comments remain blank, so string fixtures are never read.
    comments = [""] * len(source_lines)
    doc_by_line: dict[int, list[tuple[tuple[int, int], tuple[int, int], str, list[tokenize.TokenInfo]]]] = {}
    if docstrings:
        for entry in docstrings:
            for line_no in range(entry[0][0], entry[1][0] + 1):
                doc_by_line.setdefault(line_no, []).append(entry)
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:
            comments[token.start[0] - 1] = token.string[1:].removeprefix(" ")
        elif token.type == tokenize.STRING and docstrings:
            candidates = doc_by_line.get(token.start[0])
            if candidates is None:
                continue
            # AST columns count UTF-8 bytes; tokenize columns count characters.
            begin = (token.start[0], len(source_lines[token.start[0] - 1][:token.start[1]].encode("utf-8")))
            end = (token.end[0], len(source_lines[token.end[0] - 1][:token.end[1]].encode("utf-8")))
            for first, last, _value, tokens in candidates:
                if first <= begin and end <= last:
                    tokens.append(token)
                    break
    for first, _last, value, tokens in docstrings:
        yield _docstring(tokens, value, first[0])
    yield _Prose("\n".join(comments), range(1, len(comments) + 1))


def _c_comments(text: str, *, chars: bool, nested: bool, cpp: bool) -> Iterator[tuple[int, str]]:
    """Locate C-like comments, without treating Sail/SV apostrophes as strings."""
    pattern = re.compile((_CPP_RAW + "|" if cpp else "") + _C_TOKEN.pattern
                         + ("|" + _C_CHAR.pattern if chars else ""))
    depth = start = at = 0
    while token := (_BLOCK_TOKEN if depth else pattern).search(text, at):
        at = token.end()
        value = token.group()
        if depth:
            if value == "/*" and nested:
                depth += 1
            elif value == "*/":
                depth -= 1
                if not depth:
                    yield start, text[start + 2:token.start()]
        elif cpp and (delimiter := token.group("raw_delimiter")) is not None:
            ending = ")" + delimiter + '"'
            end = text.find(ending, at)
            if end < 0:
                raise ValueError("unterminated C++ raw string")
            at = end + len(ending)
        elif value == "/*":
            depth, start = 1, token.start()
        elif value.startswith("//"):
            yield token.start(), value[2:]
    if depth:
        raise ValueError("unterminated block comment")


def _prose_blocks(rel: str, text: str, *, only_candidates: bool) -> Iterator[_Prose]:
    suffix = PurePosixPath(rel).suffix
    if suffix == ".py":
        yield from _python(text, only_candidates=only_candidates)
        return
    if suffix == ".v":
        regions = []
        for part in prooflex.regions(text, strings_in_comments=True):
            if not part.closed:
                raise ValueError("unclosed string/comment or unmatched comment ending")
            if part.kind == "comment":
                regions.append((part.start, text[part.start + 2:part.end - 2]))
    else:
        regions = list(_c_comments(text, chars=suffix not in {".sail", ".sv", ".svh"},
                                   nested=suffix == ".sail", cpp=suffix in {".cc", ".cpp", ".hpp"}))
    if only_candidates and not regions:
        return
    projected = [""] * (text.count("\n") + 1)
    previous = line = 0
    for start, body in regions:
        line += text.count("\n", previous, start)
        previous = start
        for offset, value in enumerate(_normal(body).split("\n")):
            # Conventional block-comment '*' margins have no Markdown meaning.
            marginless = re.sub(r"^[ \t]*\* ?", "", value)
            separator = " " if projected[line + offset] else ""
            projected[line + offset] += separator + marginless
    yield _Prose("\n".join(projected), range(1, len(projected) + 1))


def prose(rel: str, text: str) -> Iterator[_Prose]:
    """Comment/docstring Markdown with physical source origins for every line."""
    yield from _prose_blocks(rel, text, only_candidates=False)


@cache
def link_parser(*, tables: bool = False) -> MarkdownIt:
    """Read link destinations offline, including schemes disabled for rendering."""
    from markdown_it import MarkdownIt

    class LinkParser(MarkdownIt):
        @override
        def validateLink(self, url: str) -> bool:
            # Validation reads destinations, never renders or opens them. Keep
            # file: destinations visible so local-path policy can refuse them.
            return True

    parser = LinkParser("commonmark")
    return parser.enable("table") if tables else parser


def references(rel: str, text: str) -> Iterator[Reference]:
    """Use CommonMark links, including reference-style links and excluding code."""
    for block in _prose_blocks(rel, text, only_candidates=True):
        if not _has_link_syntax(block.text):
            continue
        lines = block.text.split("\n")
        for token in link_parser().parse(block.text):
            if token.type != "inline" or token.children is None or token.map is None:
                continue
            cursor = token.map[0]
            for child in token.children:
                if child.type not in {"link_open", "image"}:
                    continue
                target = child.attrGet("href" if child.type == "link_open" else "src")
                if target is None:
                    continue
                if not isinstance(target, str):
                    raise TypeError("Markdown link destination is not text")
                # Inline tokens have block source maps. Locate an explicit URL
                # within that block when available; reference-style links retain
                # the referring block's first line rather than the definition's.
                line = next((n for n in range(cursor, token.map[1]) if target in lines[n]), cursor)
                cursor = line
                yield Reference(block.lines[line], target)


def local_target(source: str, target: str) -> tuple[str, str] | None:
    """Resolve a repository-relative URL or return None for an external destination."""
    parsed = urlsplit(target)
    if re.match(r"^[A-Za-z]:", target):
        raise ValueError("local references cannot use a Windows drive path")
    if parsed.scheme == "file":
        raise ValueError("local references cannot use a file: URL")
    if parsed.scheme or parsed.netloc:
        return None
    path, fragment = unquote(parsed.path), unquote(parsed.fragment)
    if (parsed.query or "\\" in path
            or any(ord(char) < 32 for char in path + fragment) or path.startswith("/")):
        raise ValueError("local references require a relative file path without a query")
    if not path:
        return source, fragment
    parts = list(PurePosixPath(source).parent.parts)
    for part in path.split("/"):
        if part == "..":
            if not parts:
                raise ValueError("local reference escapes the repository")
            parts.pop()
        elif part not in {"", "."}:
            if ":" in part:
                raise ValueError("local reference contains an unsafe path component")
            parts.append(part)
    return "/".join(parts), fragment


def python_names(text: str) -> set[str]:
    """Lexical qualified declarations; importing a target is never necessary."""
    names: set[str] = set()

    def bindings(target: ast.expr) -> Iterator[str]:
        if isinstance(target, ast.Name):
            yield target.id
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                yield from bindings(element)
        elif isinstance(target, ast.Starred):
            yield from bindings(target.value)

    for prefix, node in _statements(ast.parse(text)):
        if isinstance(node, _SCOPES):
            names.add(prefix + node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                names.update(prefix + name for name in bindings(target))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(prefix + node.target.id)
        elif isinstance(node, ast.TypeAlias):
            names.add(prefix + node.name.id)
    return names


def findings(root: Path, corpus: Corpus, *,
             sail_bundle: tuple[sailbundle.Bundle, dict[str, str]] | None = None) -> list[str]:
    """Validate every indexed live source reference; failures never rewrite prose."""
    faults: list[str] = []
    texts: dict[str, str] = {}
    symbols: dict[str, set[str]] = {}
    sail: dict[str, set[str]] | None = None
    root_resolved = root.resolve()
    safe_dirs: set[Path] = set()
    safe_paths: dict[str, Path] = {}

    def safe(rel: str) -> Path:
        cached = safe_paths.get(rel)
        if cached is not None:
            return cached
        path = root
        parts = PurePosixPath(rel).parts
        last = len(parts) - 1
        for index, part in enumerate(parts):
            path /= part
            if index < last:
                if path not in safe_dirs:
                    if path.is_symlink() or path.is_junction():
                        raise ValueError(f"{rel}: symbolic links and junctions are not reference targets")
                    safe_dirs.add(path)
            elif path.is_symlink() or path.is_junction():
                raise ValueError(f"{rel}: symbolic links and junctions are not reference targets")
        if not path.resolve().is_relative_to(root_resolved):
            raise ValueError(f"{rel}: reference escapes the repository")
        safe_paths[rel] = path
        return path

    def read(rel: str) -> str:
        if rel not in texts:
            texts[rel] = safe(rel).read_bytes().decode("utf-8")
        return texts[rel]

    def declarations(rel: str) -> set[str]:
        nonlocal sail
        suffix = PurePosixPath(rel).suffix
        if suffix == ".sail":
            if sail is None:
                if not {sailbundle.BUNDLE, sailbundle.SOURCE_IDENTITY} <= corpus.indexed:
                    raise ValueError("Sail bundle and source identity must be indexed")
                if sail_bundle is not None:
                    bundle_obj, owners = sail_bundle
                else:
                    raw = safe(sailbundle.BUNDLE).read_bytes()
                    bundle_obj = sailbundle.parse(raw)
                    owners = sailbundle.read_source_identity(root, raw, bundle=bundle_obj)
                sail = {owner: set[str]() for owner in owners}
                for declaration in bundle_obj.declarations():
                    file = declaration.source.file
                    owner = f"{sailbundle.SOURCE_ROOT}/{file}"
                    if file is not None and owner in sail:
                        sail[owner].add(declaration.name)
            if rel not in sail:
                raise ValueError(f"{rel}: not a recorded local Sail source owner")
            return sail[rel]
        if rel not in symbols:
            if suffix == ".py":
                symbols[rel] = python_names(read(rel))
            elif suffix == ".v":
                symbols[rel] = set(proofcites.names(read(rel)))
            elif suffix == ".md":
                doc = corpus.get(rel)
                if doc is None:
                    raise ValueError(f"{rel}: not an indexed Markdown document in the corpus")
                symbols[rel] = doc.targets
            else:
                raise ValueError(f"{rel}: fragments are unsupported for this target kind")
        return symbols[rel]

    def validate(source: str, ref: Reference) -> None:
        resolved = local_target(source, ref.target)
        if resolved is None:
            return
        target, fragment = resolved
        if target in corpus.gitlinks and not fragment:
            return
        if target not in corpus.indexed:
            prefix = target + "/" if target else ""
            if any(rel.startswith(prefix) for rel in corpus.indexed):
                if fragment:
                    raise ValueError(f"{target}: directory references cannot select a fragment")
                if not safe(target).is_dir():
                    raise ValueError(f"{target}: indexed directory is missing from the working tree")
                return
            raise ValueError(f"{target}: target is not an indexed file (paths are case-sensitive)")
        if not safe(target).is_file():
            raise ValueError(f"{target}: indexed target is missing from the working tree")
        if fragment and fragment not in declarations(target):
            raise ValueError(f"{target}: no heading, anchor or supported declaration #{fragment}")

    sources = sorted(rel for rel in corpus.indexed if is_source(rel))
    if not sources:
        return ["the index carries no live source file for comment-reference validation"]
    for source in sources:
        try:
            text = read(source)
            # Python literals can assemble links across tokens and escapes.
            if not source.endswith(".py") and not _has_link_syntax(text):
                continue
            refs = list(references(source, text))
        except (OSError, UnicodeError, ValueError, TypeError, SyntaxError, tokenize.TokenError) as exc:
            faults.append(f"{source}: cannot read source references: {exc}")
            continue
        for ref in refs:
            try:
                validate(source, ref)
            except (OSError, UnicodeError, ValueError, SyntaxError, sailbundle.BundleError) as exc:
                faults.append(f"{source}:{ref.line} {ref.target}: {exc}")
    return faults
