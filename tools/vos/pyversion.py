# SPDX-License-Identifier: Apache-2.0
"""Read the project's Python release and checker targets from its package metadata."""

import re
import sys
import tomllib
from pathlib import Path

PROJECT = "tools/pyproject.toml"
_PIN = re.compile(r"==([1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))")


def pinned_version(root: Path) -> str:
    """Require exactly one canonical major.minor.patch release."""
    project = tomllib.loads((root / PROJECT).read_text(encoding="utf-8"))
    try:
        required = project["project"]["requires-python"]
    except (KeyError, TypeError) as error:
        raise ValueError(f"{PROJECT} must declare project.requires-python") from error
    match = _PIN.fullmatch(required) if isinstance(required, str) else None
    if match is None:
        raise ValueError(f"{PROJECT} requires-python must pin one release as ==major.minor.patch")
    return match[1]


def supported_minor(root: Path) -> str:
    """Derive the language version used by Ruff and ty."""
    return pinned_version(root).rsplit(".", 1)[0]


def running_version() -> str:
    major, minor, micro, level, serial = sys.version_info
    version = f"{major}.{minor}.{micro}"
    return version if level == "final" else f"{version} ({level} {serial})"


def require_supported(root: Path) -> None:
    """Refuse a different interpreter before loading tools or synchronizing packages."""
    required = pinned_version(root)
    found = running_version()
    if found != required:
        raise ValueError(f"the tools require Python {required} from {PROJECT}; found {found}")
