# SPDX-License-Identifier: Apache-2.0
"""FreeHold guest output policy for ArenaPlan's TFLM example."""

from pathlib import Path

from arenaplan import adapters


def tflm_demo(root: Path, output: Path) -> dict[str, object]:
    root, output = root.resolve(), output.resolve()
    if output.is_relative_to(root) or not output.is_relative_to(Path("/root/build")):
        raise ValueError("TFLM guest outputs must stay below /root/build and outside the checkout")
    report = adapters.tflm_demo(output=output)
    return {**report, "output_directory": str(output)}
