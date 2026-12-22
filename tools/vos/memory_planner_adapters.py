# SPDX-License-Identifier: Apache-2.0
"""FreeHold adapter imports and guest output policy for the [TFLM example](../arenaplan/adapters.py#tflm_demo)."""

from pathlib import Path

from arenaplan import adapters
from arenaplan.adapters import (
    EXECUTORCH_COMMIT,
    EXECUTORCH_SHA256,
    INT64_MAX,
    INT64_MIN,
    MINIMALLOC_COMMIT,
    ExecuTorchAlgorithm,
    ExecuTorchModule,
    ExecuTorchResult,
    Graph,
    GraphModule,
    MiniBackend,
    MiniBuffer,
    MiniGap,
    MiniInterval,
    MiniMallocSolver,
    MiniModule,
    MiniProblem,
    MiniSolution,
    SpecAllocation,
    TensorSpec,
    UnsupportedAdapterError,
    executorch_algorithm,
    minimalloc_from_csv,
    minimalloc_instance,
    minimalloc_to_csv,
)

__all__ = [
    "EXECUTORCH_COMMIT",
    "EXECUTORCH_SHA256",
    "INT64_MAX",
    "INT64_MIN",
    "MINIMALLOC_COMMIT",
    "ExecuTorchAlgorithm",
    "ExecuTorchModule",
    "ExecuTorchResult",
    "Graph",
    "GraphModule",
    "MiniBackend",
    "MiniBuffer",
    "MiniGap",
    "MiniInterval",
    "MiniMallocSolver",
    "MiniModule",
    "MiniProblem",
    "MiniSolution",
    "SpecAllocation",
    "TensorSpec",
    "UnsupportedAdapterError",
    "executorch_algorithm",
    "minimalloc_from_csv",
    "minimalloc_instance",
    "minimalloc_to_csv",
    "tflm_demo",
]


def tflm_demo(root: Path, output: Path) -> dict[str, object]:
    root, output = root.resolve(), output.resolve()
    if output.is_relative_to(root) or not output.is_relative_to(Path("/root/build")):
        raise ValueError("TFLM guest outputs must stay below /root/build and outside the checkout")
    report = adapters.tflm_demo(output=output)
    return {**report, "output_directory": str(output)}
