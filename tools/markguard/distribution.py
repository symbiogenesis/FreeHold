# SPDX-License-Identifier: Apache-2.0
"""Check wheel and source archive notices in place without extracting members."""

import tarfile
import zipfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from .policy import relative


def _entries(archive: Path, limit: int) -> Iterator[tuple[str, bytes]]:
    if archive.name.endswith(".whl"):
        with zipfile.ZipFile(archive) as wheel:
            for entry in wheel.infolist():
                if entry.is_dir():
                    continue
                if entry.external_attr >> 28 == 10:
                    raise ValueError(f"link in distribution: {entry.filename}")
                data = b""
                if PurePosixPath(entry.filename).name in {"LICENSE", "NOTICE"}:
                    with wheel.open(entry) as member:
                        data = member.read(limit)
                yield entry.filename, data
    elif archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as source:
            for item in source:
                if item.isdir():
                    continue
                if not item.isfile():
                    raise ValueError(f"non-regular archive member: {item.name}")
                data = b""
                if PurePosixPath(item.name).name in {"LICENSE", "NOTICE"}:
                    member = source.extractfile(item)
                    if member is None:
                        raise ValueError(f"unreadable archive member: {item.name}")
                    with member:
                        data = member.read(limit)
                yield item.name, data
    else:
        raise ValueError("expected a .whl or .tar.gz archive")


def verify_distribution(root: Path, archive: Path) -> None:
    """Require exact license and attribution bytes at the standard packaging locations."""
    expected = {name: (root / name).read_bytes() for name in ("LICENSE", "NOTICE")}
    if not all(value.strip() for value in expected.values()):
        raise ValueError("empty LICENSE or NOTICE")
    limit = max(map(len, expected.values())) + 1
    wheel = archive.suffix == ".whl"
    own_package = (root / "src/markguard/__init__.py").is_file()
    seen: set[str] = set()
    notices: dict[str, bytes] = {}
    parents: set[str] = set()
    for path, data in _entries(archive, limit):
        parts = PurePosixPath(relative(path)).parts
        if path in seen:
            raise ValueError(f"duplicate archive member: {path}")
        seen.add(path)
        if not own_package and ("markguard" in parts or "markguard-pin.json" in parts):
            raise ValueError(f"development-only MarkGuard in distribution: {path}")
        if not wheel:
            parents.add(parts[0])
        if parts[-1] in expected:
            valid = (
                len(parts) == 3 and parts[0].endswith(".dist-info") and parts[1] == "licenses"
                if wheel
                else len(parts) == 2
            )
            if not valid or parts[-1] in notices:
                raise ValueError(f"unexpected notice location: {path}")
            parents.add(parts[0])
            notices[parts[-1]] = data
    if notices != expected or len(parents) != 1:
        raise ValueError(f"{archive}: missing, misplaced or changed LICENSE or NOTICE")
