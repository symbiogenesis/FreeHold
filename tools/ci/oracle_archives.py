# SPDX-License-Identifier: Apache-2.0
"""Seed the private opam cache with the original archives from the frozen recipes."""

import gzip
import hashlib
import io
import re
import subprocess
import tarfile
from pathlib import Path

from vos import receipts


def _checksum(recipe: Path, algorithm: str) -> str:
    """Use the verified opam trees as the sole owner of the accepted release digests."""
    width = {"sha256": 64, "sha512": 128}[algorithm]
    (value,) = re.findall(rf'"{algorithm}=([a-f0-9]{{{width}}})"', recipe.read_text(encoding="utf-8"))
    return str(value)


def _restore_prefix(archive: bytes) -> bytes:
    """Restore Git's original archive headers after the WasmCert repository rename."""
    now, old = b"WasmCert-Rocq-2.2.0/", b"WasmCert-Coq-2.2.0/"
    records = bytearray(gzip.decompress(archive))
    with tarfile.open(fileobj=io.BytesIO(records), mode="r:") as tar:
        for member in tar:
            start = member.offset
            end = start + 100
            name = records[start:end]
            if not name.startswith(now) or name[-1] != 0:
                raise ValueError("unexpected WasmCert archive path")
            records[start:end] = old + name[len(now):] + b"\0"
            field = slice(start + 148, start + 156)
            records[field] = b" " * 8
            records[field] = b"%07o\0" % sum(records[start:start + 512])
    return bytes(records)


def prepare(cache: Path, sources: Path) -> tuple[Path, ...]:
    """Use exact mirrors for the unavailable releases and restore the renamed archive."""
    menhir = _checksum(sources / "default/packages/menhir/menhir.20260209/opam", "sha512")
    flocq = _checksum(sources / "rocq-released/packages/coq-flocq/coq-flocq.4.2.2/opam", "sha512")
    wasm = _checksum(sources / "rocq-released/packages/coq-wasm/coq-wasm.2.2.0/opam", "sha256")
    parser = cache / "sha512" / menhir[:2] / menhir
    floating = cache / "sha512" / flocq[:2] / flocq
    module = cache / "sha256" / wasm[:2] / wasm
    for path in (parser, floating, module):
        if path.is_symlink() or not path.resolve().is_relative_to(cache.resolve()):
            raise ValueError(f"indirect oracle cache entry: {path}")
    receipts.download(f"https://opam.ocaml.org/cache/sha512/{menhir[:2]}/{menhir}", parser,
                      "69f0414b047d1d5b3507eb8277cd328a60d430bdff51de912b47adb2c25de4f3")
    if hashlib.sha512(parser.read_bytes()).hexdigest() != menhir:
        raise ValueError("cached Menhir archive differs from the frozen recipe")
    receipts.download("https://api.opensuse.org/public/source/openSUSE:Factory/flocq/"
                      "flocq-4.2.2.tar.gz?rev=37645c6bb76a550c19d43d957cd52ab4", floating,
                      "5cd63adfc1df7ec47c5abbe71591772ae6d61edeffe9d9103fdfc5566589cc5a")
    if hashlib.sha512(floating.read_bytes()).hexdigest() != flocq:
        raise ValueError("cached Flocq archive differs from the frozen recipe")
    if not module.exists():
        renamed = cache.parent / "WasmCert-Rocq-2.2.0.tar.gz"
        receipts.download("https://codeload.github.com/WasmCert/WasmCert-Rocq/tar.gz/refs/tags/v2.2.0",
                          renamed, "52d983c5d47f4619e208deb0d095ec014b3784a6bde6dec619d72c79bd41af72")
        with receipts.atomic_path(module) as pending:
            original = subprocess.run(["gzip", "-n", "-6"], input=_restore_prefix(renamed.read_bytes()),
                                      stdout=subprocess.PIPE, check=True, timeout=60)
            pending.write_bytes(original.stdout)
            if receipts.digest(pending) != wasm:
                raise ValueError("restored WasmCert archive differs from the frozen recipe")
    if receipts.digest(module) != wasm:
        raise ValueError("cached WasmCert archive differs from the frozen recipe")
    return parser, floating, module
