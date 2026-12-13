# SPDX-License-Identifier: Apache-2.0
"""Retained evidence identities, contained bundles and indexed citation validation.

A retained record preserves observed bytes. It supplies no current build or proof
acceptance; the external indexed citation and its hash own the retention relation.
"""

import ctypes
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO, cast
from urllib.parse import quote, unquote

from vos import corpus, receipts
from vos.jsonutil import unique_object

EVIDENCE = "docs/implementation/retained-evidence"
ARCHIVE_SUFFIX = ".archive.gz"
# A label describes the record; the resolved indexed target and hash identify it.
_LINK = re.compile(r"\[(?P<label>[^\]\r\n]+)\]\((?P<target><[^>\r\n]+>|[^)\s]+)\)"
                   r"(?:\s*[,(]?\s*(?:has\s+)?SHA-?256\s+`(?P<sha>[0-9a-f]{64})`)?")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COPY_CHUNK = 256 * 1024


def is_compressed_evidence(rel: str) -> bool:
    """Recognize archived records and the native gzip members of retained bundles."""
    return rel.endswith(ARCHIVE_SUFFIX) or (rel.startswith(corpus.COMPRESSED_EVIDENCE) and rel.endswith(".gz"))


def _cited(rel: str) -> str:
    """The path a citation names for the copy at `rel`; guest paths are absolute."""
    return "/" + rel if rel.startswith("root/") else rel


def _record_path(path: Path, safe_dirs: set[Path] | None = None) -> Path:
    """Locate one logical record without following links or choosing between copies."""
    if ".." in path.parts or path.name.casefold().endswith(ARCHIVE_SUFFIX):
        raise ValueError(f"invalid logical record path {path}")
    archive = path.with_name(path.name + ARCHIVE_SUFFIX)
    checked: set[Path] = set() if safe_dirs is None else safe_dirs
    _no_links(path, checked)
    _no_links(archive, checked)
    if not archive.exists():
        return path
    if path.exists():
        raise ValueError(f"colliding plain and archived records for {path}")
    return archive


def _indexed_record(path: Path, stored: Path, safe_dirs: set[Path] | None = None) -> Path:
    """Require exactly the storage representation named by the index."""
    if _record_path(path, safe_dirs) != stored:
        raise ValueError("stored path differs from the index")
    return stored


def record_exists(path: Path) -> bool:
    """Check for a plain or losslessly archived record by its original name."""
    return _record_path(path).is_file()


def _decode_record(path: Path, blob: bytes) -> bytes:
    """Remove only the outer archive layer, preserving any native compression."""
    if not path.name.endswith(ARCHIVE_SUFFIX):
        return blob
    try:
        return corpus.gzip_contents(blob)
    except (OSError, ValueError, EOFError, zlib.error) as error:
        raise ValueError(f"invalid record archive {path}: {error}") from error


def read_record_snapshot(path: Path) -> tuple[Path, bytes, bytes]:
    """Capture the physical path, stored bytes and original bytes in one read."""
    stored = _record_path(path)
    blob = stored.read_bytes()
    return stored, blob, _decode_record(stored, blob)


def read_record(path: Path) -> bytes:
    """Read the bytes originally observed at a logical record path."""
    return read_record_snapshot(path)[2]


def _tracked(root: Path) -> list[str]:
    done = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True,
                          check=True, timeout=60)
    return [name for name in done.stdout.decode("utf-8").split("\0") if name]


def _bindings(value: object) -> Iterator[tuple[str, str]]:
    """Every JSON object that binds a path to a SHA-256."""
    if isinstance(value, dict):
        path, sha = value.get("path"), value.get("sha256")
        if isinstance(path, str) and isinstance(sha, str):
            yield path, sha
        for item in value.values():
            yield from _bindings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _bindings(item)


def _manifest_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """A retained map may not conceal a member beneath a duplicate JSON key."""
    return unique_object(pairs, duplicate_error=lambda key: ValueError(f"duplicate manifest key {key!r}"))


def _manifest_files(blob: bytes) -> dict[str, object]:
    document = json.loads(blob.decode("utf-8"), object_pairs_hook=_manifest_object)
    files = document.get("files") if isinstance(document, dict) else None
    if not isinstance(files, dict) or not files:
        raise ValueError("bundle manifest requires a nonempty files map")
    return cast("dict[str, object]", files)


def _member_path(evidence: Path, manifest: Path, path: object) -> str:
    """Portable relative names must stay beneath their manifest's own directory."""
    if not isinstance(path, str) or not path:
        raise ValueError("member path must be a nonempty relative name")
    portable = path.replace("\\", "/")
    windows, posix = PureWindowsPath(path), PurePosixPath(portable)
    if windows.drive or windows.root or posix.is_absolute() or ".." in posix.parts:
        raise ValueError(f"absolute or traversing member path {path!r}")
    target = (manifest.parent / portable).resolve()
    if target == manifest or not target.is_relative_to(manifest.parent):
        raise ValueError(f"self or escaping member path {path!r}")
    return target.relative_to(evidence).as_posix()


@dataclass(frozen=True)
class _Identity:
    sha256: str
    size: int


def _bytes_identity(data: bytes) -> _Identity:
    return _Identity(receipts.digest_bytes(data), len(data))


def _gzip_identity(source: BinaryIO) -> _Identity:
    try:
        with gzip.GzipFile(fileobj=source) as decoded:
            digest, size = receipts.digest_stream(decoded)
            return _Identity(digest, size)
    except (OSError, EOFError, zlib.error):
        # Preserve the one-shot decoder's error classification and diagnostics.
        source.seek(0)
        return _bytes_identity(gzip.decompress(source.read()))


def _identity(data: _Identity, sha: object, count: object, role: str) -> None:
    if (not isinstance(sha, str) or _SHA256.fullmatch(sha) is None
            or type(count) is not int or count < 0):
        raise ValueError(f"{role} identity requires SHA-256 and a nonnegative byte count")
    if data.size != count or data.sha256 != sha:
        raise ValueError(f"{role} hash or size does not match the retained bytes")


def _member_bytes(blob: bytes | None, identity: _Identity, entry: dict[str, object]) -> int:
    """Check the stored bytes and, for gzip, the decoded content separately."""
    encoding = entry.get("encoding", "identity")
    if encoding not in ("identity", "gzip"):
        raise ValueError(f"unknown member encoding {encoding!r}")
    stored = encoding == "gzip" or "stored_sha256" in entry or "stored_bytes" in entry
    if stored:
        _identity(identity, entry.get("stored_sha256"), entry.get("stored_bytes"), "stored")
    content = identity
    if encoding == "gzip":
        if blob is None or not blob.startswith(b"\x1f\x8b"):
            raise ValueError("gzip member lacks a gzip header")
        content = _gzip_identity(io.BytesIO(blob))
    _identity(content, entry.get("sha256"), entry.get("bytes"), "content")
    return 1 + int(stored)


def _distinct_member(evidence: Path, manifest: Path, path: object, targets: set[str]) -> str:
    member = _member_path(evidence, manifest, path)
    folded = member.casefold()
    if folded in targets:
        raise ValueError(f"colliding member path {member!r}")
    targets.add(folded)
    return member


def _check_member(blob: bytes | None, copy_id: _Identity, entry: dict[str, object]) -> tuple[int, str | None]:
    try:
        return _member_bytes(blob, copy_id, entry), None
    except (OSError, ValueError, EOFError, zlib.error) as error:
        return 0, str(error)


def _bundles(evidence: Path, names: set[str], data: dict[str, bytes], copies: dict[str, _Identity],
             roots: set[str]) -> tuple[list[str], set[str], int]:
    """Only independently linked, SHA-bound manifests confer member citation.

    A nested manifest is retained as bytes; it needs its own external root before
    its children count. Internal links or a cycle never create an external root.
    """
    findings: list[str] = []
    seen: set[str] = set()
    compared = 0
    checks: list[tuple[str, str, str, bytes | None, _Identity, dict[str, object]]] = []
    for owner in sorted(name for name in names if PurePosixPath(name).name == "manifest.json"):
        if owner not in roots:
            findings.append(f"{owner}: bundle has no externally linked SHA-bound root")
        if owner not in data:
            continue
        try:
            files = _manifest_files(data[owner])
        except ValueError as error:
            findings.append(f"{owner}: invalid bundle schema ({error})")
            continue
        # The evidence root and owner do not vary between members. Resolve
        # each member itself before applying the same containment checks.
        manifest = (evidence / owner).resolve()
        targets: set[str] = set()
        for key, entry in files.items():
            if not isinstance(entry, dict):
                findings.append(f"{owner}: member {key!r} is not an identity record")
                continue
            try:
                member = _distinct_member(evidence, manifest, entry.get("path", key), targets)
            except ValueError as error:
                findings.append(f"{owner}: member {key!r} is invalid ({error})")
                continue
            if member not in copies:
                findings.append(f"{owner}: member {key!r} names no indexed readable copy: {member}")
                continue
            checks.append((owner, key, member, data.get(member), copies[member], entry))
    if len(checks) > 1:
        workers = min(8, os.process_cpu_count() or 1, len(checks))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(
                lambda task: _check_member(task[3], task[4], task[5]), checks,
            ))
    else:
        results = [_check_member(task[3], task[4], task[5]) for task in checks]
    for (owner, key, member, _blob, _copy_id, _entry), (checked, err) in zip(
        checks, results, strict=True,
    ):
        if err is not None:
            findings.append(f"{owner}: member {key!r} is invalid ({err})")
            continue
        compared += checked
        if owner in roots:
            seen.add(_cited(member))
    return findings, seen, compared


def _read_copy(path: Path, rel: str) -> tuple[bytes | None, _Identity | None, list[str]]:
    local_findings: list[str] = []
    try:
        blob = _decode_record(path, path.read_bytes())
    except (OSError, ValueError) as error:
        local_findings.append(f"{rel}: retained copy cannot be read ({error})")
        return None, None, local_findings
    identity = _bytes_identity(blob)
    if rel.endswith(".json"):
        try:
            json.loads(blob.decode("utf-8"))
        except ValueError as err:
            local_findings.append(f"{rel}: not valid JSON ({err})")
    # All later plain-member and citation checks need only this observed identity.
    # Keep actual bytes only where a manifest or the gzip decoder can inspect
    # them, independent of the file extension, and never reopen a copy.
    if PurePosixPath(rel).name != "manifest.json" and not blob.startswith(b"\x1f\x8b"):
        return None, identity, local_findings
    return blob, identity, local_findings


def _scan_tracked_file(
    root: Path,
    name: str,
    evidence: Path,
    prefix: str,
    by_cited: dict[str, str],
    top_groups: dict[str, list[tuple[str, list[str]]]],
    copies: dict[str, _Identity],
    stored_paths: dict[str, str],
) -> tuple[list[str], set[str], set[str], int]:
    logical = name.removesuffix(ARCHIVE_SUFFIX)
    if logical == name:
        text = (root / name).read_text(encoding="utf-8", errors="replace")
    else:
        try:
            stored_path = _indexed_record(root / logical, root / name)
            text = _decode_record(stored_path, stored_path.read_bytes()).decode("utf-8")
        except (OSError, ValueError) as error:
            return [f"{name}: citation record cannot be read ({error})"], set(), set(), 0
    # An exact citation must contain its directory prefix, including the slash.
    present = {
        cited
        for top, dirs in top_groups.items()
        if not top or top in text
        for directory, members in dirs
        if directory in text
        for cited in members
        if cited in text
    }
    local_findings: list[str] = []
    local_seen: set[str] = set()
    local_roots: set[str] = set()
    local_compared = 0
    if logical.endswith(".json"):
        if not present:
            return local_findings, local_seen, local_roots, local_compared
        try:
            document = json.loads(text)
        except ValueError as error:
            local_findings.append(f"{name}: not valid JSON ({error})")
            return local_findings, local_seen, local_roots, local_compared
        local_seen.update(present)
        for path, sha in _bindings(document):
            if path in by_cited:
                local_compared += 1
                copy = copies.get(by_cited[path])
                if copy is None or sha != copy.sha256:
                    local_findings.append(f"{name}: binds {path} to {sha}, "
                                          f"not its retained copy's bytes")
                else:
                    local_roots.add(by_cited[path])
        return local_findings, local_seen, local_roots, local_compared
    local_seen.update(present)
    doc_parent = PurePosixPath(name).parent
    for match in _LINK.finditer(text):
        named = unquote(match["target"].strip("<>").split("#", 1)[0])
        if not named or named.startswith(("http://", "https://", "mailto:")):
            continue
        if ("\\" not in named and not named.startswith("/")
                and ":" not in named.split("/", 1)[0]):
            parts = list(doc_parent.parts)
            escaped = False
            for part in named.split("/"):
                if part == "..":
                    if not parts:
                        escaped = True
                        break
                    parts.pop()
                elif part not in ("", "."):
                    parts.append(part)
            if not escaped:
                lexical = "/".join(parts)
                if lexical != EVIDENCE and not lexical.startswith(prefix):
                    continue
        target = ((root / name).parent / named).resolve()
        if not target.is_relative_to(evidence):
            continue
        stored = target.relative_to(evidence).as_posix()
        if stored == "README.md":
            continue  # The directory's guide is documentation, not retained evidence.
        rel = stored.removesuffix(ARCHIVE_SUFFIX)
        if stored_paths.get(rel) != stored or rel not in copies:
            local_findings.append(f"{name}: links {match['target']}, which is not a retained copy")
            continue
        local_seen.add(_cited(rel))
        if match["sha"]:
            local_compared += 1
            if match["sha"] != copies[rel].sha256:
                local_findings.append(f"{name}: records SHA256 {match['sha']} beside "
                                      f"{_cited(rel)}, not its retained copy's bytes")
            else:
                local_roots.add(rel)
    if present:
        local_findings.extend(f"{name}: cites {cited} without linking its retained copy"
                              for cited in by_cited if cited in present
                              if re.search(r"(?<!\[)" + re.escape(f"`{cited}`"), text))
    return local_findings, local_seen, local_roots, local_compared


def findings(root: Path) -> tuple[list[str], int]:
    """Each disagreement between the copies and their citations, and the hashes compared."""
    tracked = _tracked(root)
    prefix = EVIDENCE + "/"
    findings: list[str] = []
    stored_paths: dict[str, str] = {}
    seen_paths: set[str] = set()
    for name in tracked:
        if not name.startswith(prefix) or name == prefix + "README.md":
            continue
        stored = name[len(prefix):]
        rel = stored.removesuffix(ARCHIVE_SUFFIX)
        if rel.casefold() in seen_paths:
            findings.append(f"{stored}: colliding retained record path {rel}")
            continue
        seen_paths.add(rel.casefold())
        stored_paths[rel] = stored
    names = set(stored_paths)
    data: dict[str, bytes] = {}
    copies: dict[str, _Identity] = {}
    safe_dirs: set[Path] = set()
    readable: list[str] = []
    for rel in sorted(names):
        try:
            _indexed_record(root / prefix / rel, root / prefix / stored_paths[rel], safe_dirs)
        except (OSError, ValueError) as error:
            findings.append(f"{rel}: retained copy cannot be read ({error})")
        else:
            readable.append(rel)
    if len(readable) > 8:
        workers = min(8, os.process_cpu_count() or 1, len(readable))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            read_results = list(pool.map(
                lambda rel: _read_copy(root / prefix / stored_paths[rel], rel), readable,
            ))
    else:
        read_results = [_read_copy(root / prefix / stored_paths[rel], rel) for rel in readable]
    for rel, (blob, identity, local_findings) in zip(readable, read_results, strict=True):
        if identity is not None:
            copies[rel] = identity
        if blob is not None:
            data[rel] = blob
        findings.extend(local_findings)
    by_cited = {_cited(rel): rel for rel in names}
    by_directory: dict[str, list[str]] = {}
    for name in by_cited:
        directory, slash, _ = name.rpartition("/")
        by_directory.setdefault(directory + slash, []).append(name)
    top_groups: dict[str, list[tuple[str, list[str]]]] = {}
    for directory, members in by_directory.items():
        top = directory.partition("/")[0] + "/" if "/" in directory else ""
        top_groups.setdefault(top, []).append((directory, members))
    evidence = (root / EVIDENCE).resolve()
    compared = 0
    seen: set[str] = set()
    roots: set[str] = set()
    scan_names = [name for name in tracked if not name.startswith(prefix)
                  and name.endswith((".md", ".json", ".json" + ARCHIVE_SUFFIX))]
    if len(scan_names) > 32:
        workers = min(8, os.process_cpu_count() or 1, len(scan_names))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            scan_results = list(pool.map(
                lambda name: _scan_tracked_file(
                    root, name, evidence, prefix, by_cited, top_groups, copies, stored_paths,
                ),
                scan_names,
            ))
    else:
        scan_results = [
            _scan_tracked_file(root, name, evidence, prefix, by_cited, top_groups, copies, stored_paths)
            for name in scan_names
        ]
    for local_findings, local_seen, local_roots, local_compared in scan_results:
        findings.extend(local_findings)
        seen.update(local_seen)
        roots.update(local_roots)
        compared += local_compared
    bundled, members, hashes = _bundles(evidence, names, data, copies, roots)
    findings += bundled
    seen |= members
    compared += hashes
    findings.extend(f"{by_cited[cited]}: no tracked file cites {cited}"
                    for cited in sorted(set(by_cited) - seen))
    return findings, compared


@dataclass(frozen=True)
class Member:
    """One explicitly selected source, its retained name and stored encoding."""

    source: Path
    path: str
    encoding: str = "identity"


@dataclass(frozen=True)
class Bundle:
    """The published manifest and a citation for the caller's owning note."""

    manifest: Path
    sha256: str
    citation: str


def _portable(path: str) -> str:
    """A canonical member name with one spelling on both supported host platforms."""
    if (not path or "\\" in path or re.search(r"%[A-Za-z_][A-Za-z0-9_]*%", path)
            or PureWindowsPath(path).drive
            or PurePosixPath(path).is_absolute()
            or PurePosixPath(path).as_posix() != path
            or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError(f"noncanonical, absolute or traversing retained name {path!r}")
    for part in path.split("/"):
        if (any(ord(char) < 32 or char in '<>:"|?*' for char in part)
                or part.endswith((".", " "))
                or unicodedata.normalize("NFC", part) != part
                or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part)):
            raise ValueError(f"ambiguous retained name {path!r}")
    return path


def _no_links(path: Path, safe_dirs: set[Path] | None = None) -> None:
    """Refuse symbolic links and Windows junctions in any path component."""
    if path.is_symlink() or path.is_junction():
        raise ValueError(f"symlink or junction in retained path {path}")
    if safe_dirs is None:
        for component in path.parents:
            if component.is_symlink() or component.is_junction():
                raise ValueError(f"symlink or junction in retained path {component}")
        return
    unverified: list[Path] = []
    for component in path.parents:
        if component in safe_dirs:
            break
        if component.is_symlink() or component.is_junction():
            raise ValueError(f"symlink or junction in retained path {component}")
        unverified.append(component)
    safe_dirs.update(unverified)


def _publish(pending: Path, destination: Path) -> None:
    """Atomically rename a directory without replacing even an empty destination.

    Windows rename already refuses an existing target. Linux rename alone replaces
    empty directories; renameat2's RENAME_NOREPLACE closes that publication race.
    Unsupported filesystems fail rather than falling back to a replacing rename.
    """
    if sys.platform == "win32":
        pending.rename(destination)
    elif sys.platform == "linux":
        try:
            operation = ctypes.CDLL(None, use_errno=True).renameat2
        except AttributeError as error:
            raise ValueError("the system C library provides no atomic nonreplacing rename") from error
        operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                              ctypes.c_char_p, ctypes.c_uint]
        operation.restype = ctypes.c_int
        if operation(-100, os.fsencode(pending), -100, os.fsencode(destination), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(destination))
    else:
        raise ValueError(f"atomic new-bundle publication is unsupported on {sys.platform}")


def _copy(source: Path, output: Path) -> _Identity:
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as incoming, output.open("wb") as outgoing:
        while chunk := incoming.read(_COPY_CHUNK):
            outgoing.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    return _Identity(digest.hexdigest(), size)


def produce(root: Path, destination: str, members: list[Member], *,
            note: Path, label: str = "Retained evidence bundle") -> Bundle:
    """Copy a complete new bundle; never edit a note, stage files or replace evidence.

    A private sibling holds all member bytes and the manifest until the final atomic
    publication. An exception or interruption publishes no destination. Existing
    directories, symlinks, ambiguous names and nested manifests are refused.
    """
    _no_links(root.absolute())
    root = root.resolve(strict=True)
    base = root / EVIDENCE
    target = base / _portable(destination)
    _no_links(target)
    directory = base
    for part in target.relative_to(base).parts:
        if directory.is_dir():
            aliases = [child.name for child in directory.iterdir()
                       if child.name.casefold() == part.casefold() and child.name != part]
            if aliases:
                raise ValueError(f"ambiguous retained destination spelling {part!r}: {aliases}")
        directory /= part
    if target.exists():
        raise FileExistsError(f"retained destination already exists: {target}")
    note = note if note.is_absolute() else root / note
    if re.search(r"%[A-Za-z_][A-Za-z0-9_]*%", str(note)):
        raise ValueError(f"unexpanded environment variable in owning note: {note}")
    _no_links(note)
    note = note.resolve()
    if not note.is_relative_to(root) or note.is_relative_to(base):
        raise ValueError("the owning note must be outside retained evidence and inside the checkout")
    if note.suffix != ".md":
        raise ValueError("a generated Markdown citation requires an owning .md note")
    if not label.strip() or any(char in label for char in "[]\r\n"):
        raise ValueError("citation label must be nonempty single-line Markdown link text")
    if not members:
        raise ValueError("a retained bundle requires explicitly selected source files")
    selected: list[tuple[Member, Path]] = []
    names: set[str] = set()
    spellings: dict[str, str] = {}
    for member in members:
        path = _portable(member.path)
        folded = path.casefold()
        if folded.endswith(ARCHIVE_SUFFIX):
            raise ValueError(f"reserved archive suffix in member name {path!r}")
        if any(part.casefold() == "manifest.json" for part in path.split("/")):
            raise ValueError("a selected member may not be a nested or replacement manifest")
        if (folded in names or any(folded.startswith(name + "/")
                                   or name.startswith(folded + "/") for name in names)):
            raise ValueError(f"colliding retained member names: {path}")
        names.add(folded)
        for count in range(1, len(path.split("/")) + 1):
            prefix = "/".join(path.split("/")[:count])
            prior = spellings.setdefault(prefix.casefold(), prefix)
            if prior != prefix:
                raise ValueError(f"ambiguous retained member spelling: {prior!r}, {prefix!r}")
        if member.encoding not in ("identity", "gzip"):
            raise ValueError(f"unknown member encoding {member.encoding!r}")
        source = member.source if member.source.is_absolute() else root / member.source
        if re.search(r"%[A-Za-z_][A-Za-z0-9_]*%", str(source)):
            raise ValueError(f"unexpanded environment variable in selected source: {source}")
        _no_links(source)
        if not source.is_file():
            raise ValueError(f"selected source is not a regular file: {source}")
        selected.append((member, source))
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".retain-", dir=target.parent) as staging:
        pending = Path(staging) / "bundle"
        pending.mkdir()
        identities: dict[str, object] = {}
        for member, source in selected:
            _no_links(source)
            output = pending / member.path
            output.parent.mkdir(parents=True, exist_ok=True)
            stored = _copy(source, output)
            entry: dict[str, object] = {"path": member.path, "encoding": member.encoding}
            content = stored
            if member.encoding == "gzip":
                if not stored.size:
                    raise ValueError("gzip member lacks a gzip header")
                with output.open("rb") as copied:
                    content = _gzip_identity(copied)
                entry.update(stored_sha256=stored.sha256, stored_bytes=stored.size)
            entry.update(sha256=content.sha256, bytes=content.size)
            identities[member.path] = entry
        manifest = pending / "manifest.json"
        receipts.write(manifest, {"files": identities})
        sha = receipts.digest(manifest)
        _no_links(target)
        _publish(pending, target)
    manifest = target / "manifest.json"
    relative = manifest.relative_to(note.parent, walk_up=True).as_posix()
    citation = f"[{label}]({quote(relative, safe='/.-')}), SHA256 `{sha}`."
    return Bundle(manifest, sha, citation)
