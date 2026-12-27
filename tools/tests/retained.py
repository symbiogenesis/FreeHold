# SPDX-License-Identifier: Apache-2.0
"""Build mutable evidence fixtures with the logical member names from their manifests."""

from pathlib import Path

from vos.corpus import find_root
from vos.retained_evidence import ARCHIVE_SUFFIX, EVIDENCE, read_record

HOLDFAST_FIXTURES = find_root() / EVIDENCE / "holdfast-reader-fixtures"


def copy_records(source: Path, destination: Path) -> None:
    """Expand each logical member once when fixtures share a retained bundle."""
    if source.is_symlink() or destination.is_symlink():
        raise ValueError("linked evidence fixture directory")
    destination.mkdir(parents=True, exist_ok=True)
    for member in source.iterdir():
        if member.is_dir():
            copy_records(member, destination / member.name)
        else:
            name = member.name.removesuffix(ARCHIVE_SUFFIX)
            data = read_record(source / name)
            target = destination / name
            if target.is_file() and read_record(target) == data:
                continue
            with target.open("xb") as stream:
                stream.write(data)
