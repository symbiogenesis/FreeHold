# SPDX-License-Identifier: Apache-2.0
"""Build mutable evidence fixtures with the logical member names from their manifests."""

from pathlib import Path

from vos.corpus import ARCHIVE_SUFFIX
from vos.retained_evidence import read_record


def copy_records(source: Path, destination: Path) -> None:
    """Expand the storage layer only, refusing linked or duplicate members."""
    if source.is_symlink() or destination.is_symlink():
        raise ValueError("linked evidence fixture directory")
    destination.mkdir(parents=True, exist_ok=True)
    for member in source.iterdir():
        if member.is_dir():
            copy_records(member, destination / member.name)
        else:
            name = member.name.removesuffix(ARCHIVE_SUFFIX)
            data = read_record(source / name)
            with (destination / name).open("xb") as stream:
                stream.write(data)
