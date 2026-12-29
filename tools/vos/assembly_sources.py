# SPDX-License-Identifier: Apache-2.0
"""Source inventory shared by [assembly and image receipts](../README.md#updating-cheriasm)."""

from pathlib import Path
from typing import Final

from cheriasm.pin import verified_paths
from vos import dialectgen

_ROOT: Final = Path(__file__).resolve().parents[2]
PACKAGE: Final = tuple(path.relative_to(_ROOT).as_posix() for path in verified_paths(_ROOT / "tools"))
PIN: Final = PACKAGE[0]
# Import discovery covers Python modules. Receipts also need the pin and typing marker.
PACKAGE_DATA: Final = tuple(name for name in PACKAGE if not name.endswith(".py"))
INPUTS: Final = (*PACKAGE, "tools/vos/assembly_sources.py", "tools/vos/asm.py",
                 "tools/vos/dialect.py", "tools/vos/image.py", dialectgen.TABLE)
