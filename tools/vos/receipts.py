# SPDX-License-Identifier: Apache-2.0
"""Content identities, verified downloads and atomic publication of tool artifacts.

A receipt records a run; it never substitutes for the checker that produced it.
Consumers compare the complete input and output manifests before reusing evidence.
"""

import atexit
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Generator, Iterable
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Protocol

from vos import proofenv
from vos.atomic import atomic_path as _atomic_path


class _Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


_CNG_LOCK = threading.Lock()
_CNG_CACHE: list[tuple[Any, Any, bool] | None] = []


def _cng() -> tuple[Any, Any, bool] | None:
    """Lazily initialize Windows CNG SHA-256 provider (`bcrypt.dll`), thread-safely."""
    if sys.platform != "win32":
        return None
    if _CNG_CACHE:
        return _CNG_CACHE[0]
    with _CNG_LOCK:
        if _CNG_CACHE:
            return _CNG_CACHE[0]
        result: tuple[Any, Any, bool] | None = None
        try:
            bcrypt = ctypes.WinDLL("bcrypt")
            ntstatus, handle, wchar_p, ulong, void_p = (
                ctypes.c_long, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_void_p,
            )
            bcrypt.BCryptOpenAlgorithmProvider.argtypes = [void_p, wchar_p, wchar_p, ulong]
            bcrypt.BCryptOpenAlgorithmProvider.restype = ntstatus
            bcrypt.BCryptCloseAlgorithmProvider.argtypes = [handle, ulong]
            bcrypt.BCryptCloseAlgorithmProvider.restype = ntstatus
            bcrypt.BCryptCreateHash.argtypes = [handle, void_p, void_p, ulong, void_p, ulong, ulong]
            bcrypt.BCryptCreateHash.restype = ntstatus
            bcrypt.BCryptHashData.argtypes = [handle, void_p, ulong, ulong]
            bcrypt.BCryptHashData.restype = ntstatus
            bcrypt.BCryptFinishHash.argtypes = [handle, void_p, ulong, ulong]
            bcrypt.BCryptFinishHash.restype = ntstatus
            bcrypt.BCryptDestroyHash.argtypes = [handle]
            bcrypt.BCryptDestroyHash.restype = ntstatus
            has_oneshot = hasattr(bcrypt, "BCryptHash")
            if has_oneshot:
                bcrypt.BCryptHash.argtypes = [handle, void_p, ulong, void_p, ulong, void_p, ulong]
                bcrypt.BCryptHash.restype = ntstatus
            alg = handle()
            if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "SHA256", None, 0) == 0:
                atexit.register(bcrypt.BCryptCloseAlgorithmProvider, alg, 0)
                result = (bcrypt, alg, has_oneshot)
        except (OSError, AttributeError):
            result = None
        _CNG_CACHE.append(result)
        return result


def digest_bytes(data: bytes | bytearray | memoryview) -> str:
    """Return the SHA-256 hex digest of `data`."""
    raw = data if isinstance(data, bytes) else bytes(data)
    cng = _cng()
    if cng is not None and len(raw) <= 0xFFFFFFFF:
        bcrypt, alg, has_oneshot = cng
        out = (ctypes.c_ubyte * 32)()
        if has_oneshot:
            if bcrypt.BCryptHash(alg, None, 0, raw, len(raw), out, 32) == 0:
                return bytes(out).hex()
        else:
            hobj = ctypes.c_void_p()
            if bcrypt.BCryptCreateHash(alg, ctypes.byref(hobj), None, 0, None, 0, 0) == 0:
                try:
                    if (bcrypt.BCryptHashData(hobj, raw, len(raw), 0) == 0
                            and bcrypt.BCryptFinishHash(hobj, out, 32, 0) == 0):
                        return bytes(out).hex()
                finally:
                    bcrypt.BCryptDestroyHash(hobj)
    return hashlib.sha256(raw).hexdigest()


def digest_stream(stream: _Readable, *, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    """Return `(sha256_hex, byte_count)` by reading `stream` sequentially to EOF."""
    # Windows CNG receives each buffer length as an unsigned 32-bit integer.
    if not 1 <= chunk_size <= 0xFFFFFFFF:
        raise ValueError("chunk_size must be a positive 32-bit unsigned integer")
    first = stream.read(chunk_size)
    if not first:
        return digest_bytes(first), 0
    second = stream.read(chunk_size)
    if not second:
        return digest_bytes(first), len(first)
    total = len(first) + len(second)
    cng = _cng()
    if cng is not None:
        bcrypt, alg, _ = cng
        hobj = ctypes.c_void_p()
        if bcrypt.BCryptCreateHash(alg, ctypes.byref(hobj), None, 0, None, 0, 0) == 0:
            out = (ctypes.c_ubyte * 32)()
            try:
                if (bcrypt.BCryptHashData(hobj, first, len(first), 0) == 0
                        and bcrypt.BCryptHashData(hobj, second, len(second), 0) == 0):
                    ok = True
                    while chunk := stream.read(chunk_size):
                        total += len(chunk)
                        if bcrypt.BCryptHashData(hobj, chunk, len(chunk), 0) != 0:
                            ok = False
                            break
                    if ok and bcrypt.BCryptFinishHash(hobj, out, 32, 0) == 0:
                        return bytes(out).hex(), total
            finally:
                bcrypt.BCryptDestroyHash(hobj)
            raise OSError("Windows CNG SHA-256 stream hashing failed")
    hasher = hashlib.sha256()
    hasher.update(first)
    hasher.update(second)
    while chunk := stream.read(chunk_size):
        total += len(chunk)
        hasher.update(chunk)
    return hasher.hexdigest(), total


def digest(path: Path) -> str:
    """Hash the bytes of one artifact, failing when it is absent or unreadable."""
    with path.open("rb") as stream:
        return digest_stream(stream)[0]


def file_digests(root: Path, names: Iterable[str]) -> dict[str, str]:
    """Hash a caller's declared files in order, preserving their exact manifest keys."""
    return {name: digest(root / name) for name in names}


@contextmanager
def atomic_path(path: Path) -> Generator[Path]:
    """Publish only on successful exit; callers close all handles before returning."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _atomic_path(path) as pending:
        yield pending


def download(url: str, target: Path, expected: str) -> None:
    """Authenticate cached bytes and publish new downloads only after verification."""
    import urllib.request  # ordinary receipt paths need no HTTP stack

    if target.exists():
        if digest(target) != expected:
            raise ValueError(f"{target}: cached download SHA256 does not match {expected}")
        return
    with atomic_path(target) as pending:
        # Callers supply owned HTTPS release URLs, never workflow expressions.
        with (urllib.request.urlopen(url, timeout=120) as response,  # noqa: S310
              pending.open("wb") as stream):
            shutil.copyfileobj(response, stream)
        if digest(pending) != expected:
            raise ValueError(f"{url}: downloaded SHA256 does not match {expected}")


def snapshot(root: Path, paths: Iterable[Path]) -> dict[str, str]:
    """A deterministic manifest of files relative to their declared root."""
    base = root.resolve()
    named = {path.resolve().relative_to(base).as_posix(): path for path in paths}
    return {name: digest(named[name]) for name in sorted(named)}


def executables(*names: str) -> dict[str, str]:
    """Identify the actual executables selected by PATH, not only version labels."""
    found: dict[str, str] = {}
    for name in names:
        path = shutil.which(name)
        if path is None:
            raise FileNotFoundError(f"required executable is missing: {name}")
        found[str(Path(path).resolve())] = digest(Path(path))
    return found


def inputs(root: Path, *pathspecs: str) -> dict[str, str]:
    """Working bytes of tracked and new inputs, plus pinned gitlink identities.

Ignored build products are excluded. Deleted tracked inputs fail instead of
disappearing from the manifest. Git's own pathspecs select each command's closure.
"""
    manifest: dict[str, str] = {}
    to_hash: list[str] = []
    # Git emits staged records with metadata and untracked records as bare paths.
    # Separate streams keep tabs in untracked filenames from becoming metadata.
    for listing in ("--stage", "--others"):
        done = subprocess.run(
            ["git", "ls-files", listing, "--exclude-standard", "-z", "--", *pathspecs],
            cwd=root, capture_output=True, check=False,
            env={**os.environ, **proofenv.git_env(root)}, timeout=60)
        if done.returncode:
            raise RuntimeError(done.stderr.decode("utf-8", errors="replace").strip())
        for entry in done.stdout.decode("utf-8").split("\0"):
            if not entry:
                continue
            rel = entry
            if listing == "--stage":
                head, _, rel = entry.partition("\t")
                if head.split()[2] != "0":
                    raise ValueError(f"unmerged input: {rel}")
                if head.startswith("160000 "):
                    manifest[rel] = "gitlink:" + head.split()[1]
                    continue
            to_hash.append(rel)
    # Assembly receipts request exact package files. The verified checkout
    # cache is ignored by Git, so retain those inputs alongside the pin.
    to_hash.extend(name for name in pathspecs
                   if name.startswith("tools/cheriasm/") and Path(name).parent == Path("tools/cheriasm")
                   and name not in to_hash)
    if len(to_hash) > 8:
        with ThreadPoolExecutor(max_workers=min(16, len(to_hash))) as pool:
            digests = list(pool.map(lambda rel: digest(root / rel), to_hash))
        manifest.update(zip(to_hash, digests, strict=True))
    else:
        manifest.update({rel: digest(root / rel) for rel in to_hash})
    if not manifest:
        raise ValueError("no inputs were found for the evidence record")
    return dict(sorted(manifest.items()))


def write(path: Path, payload: object) -> None:
    """Replace a complete receipt atomically, preserving the old one on failure."""
    with (atomic_path(path) as pending,
          pending.open("w", encoding="utf-8", newline="") as stream):
        json.dump(payload, stream, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
