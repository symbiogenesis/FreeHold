# SPDX-License-Identifier: Apache-2.0
"""Source inventory shared by [assembly and image receipts](../README.md#updating-cheriasm)."""

from typing import Final

from vos import dialectgen

PIN: Final = "tools/cheriasm-pin.json"
PACKAGE: Final = (PIN, "tools/cheriasm/__init__.py", "tools/cheriasm/__main__.py",
                  "tools/cheriasm/asm.py", "tools/cheriasm/dialect.py",
                  "tools/cheriasm/image.py", "tools/cheriasm/pin.py")
INPUTS: Final = (*PACKAGE, "tools/vos/assembly_sources.py", "tools/vos/asm.py",
                 "tools/vos/dialect.py", "tools/vos/image.py", dialectgen.TABLE)
