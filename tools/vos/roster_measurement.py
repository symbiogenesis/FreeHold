# SPDX-License-Identifier: Apache-2.0
"""Shared input snapshots for the composed-roster measurement commands."""

from collections.abc import Callable, Iterable
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from vos.jsonc import Json
    from vos.ring_measurement import Analysis


def read_inputs(paths: Iterable[tuple[str, Path]],
                record_digest: Callable[[str, str], None]) -> dict[str, bytes]:
    """Bind every readable input, then refuse on the first ordered read error."""
    inputs: dict[str, bytes] = {}
    errors: list[OSError] = []
    for name, path in paths:
        try:
            inputs[name] = path.read_bytes()
        except OSError as error:
            errors.append(error)
        else:
            record_digest(f"{name}_sha256", sha256(inputs[name]).hexdigest())
    if errors:
        raise errors[0]
    return inputs


def join_allocation(queue: Analysis, allocation: bytes, expected: bytes) -> dict[str, Json]:
    """Check a separately bound teardown capture for the ring workload's identity and interval."""
    from vos import allocation_churn

    bound = allocation_churn.expected_identity(expected)
    measured = allocation_churn.analyze(allocation, bound)
    for field in sorted(allocation_churn.IDENTITY_KEYS):
        if getattr(bound, field) != queue.identity[field]:
            raise ValueError(f"allocation and ring captures differ at {field}")
    if measured["window"] != asdict(queue.window):
        raise ValueError("allocation and ring captures use different observation windows")
    return measured
