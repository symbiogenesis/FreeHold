# SPDX-License-Identifier: Apache-2.0
"""Read-only repository licensing checks for existing tracked-file corpora."""

from .manifest import Coverage, scan_manifest
from .marks import Marks, classification, opening_fault, scan_marks
from .policy import Policy, kind_of, load

__all__ = [
    "Coverage",
    "Marks",
    "Policy",
    "classification",
    "kind_of",
    "load",
    "opening_fault",
    "scan_manifest",
    "scan_marks",
]
