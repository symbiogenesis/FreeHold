# SPDX-License-Identifier: Apache-2.0
"""Host tests for [authenticated_kernel_boot.py](../vos/authenticated_kernel_boot.py)."""

from vos import authenticated_kernel_boot as akb

from tests.harness import TOOLS, Case, ensure

_ROOT = TOOLS.parent


def _envelope_and_layout() -> None:
    env = akb.build_stage2_envelope(b"\x13\x00\x00\x00" * 4, b"\x00" * 512)
    ensure(env["magic"] == "VOSKERN1", "wrong magic")
    ensure(env["payload_bytes"] == 528, "wrong payload length")
    env2 = akb.build_stage2_envelope(b"\x14\x00\x00\x00" * 4, b"\x00" * 512)
    ensure(env["hmac_sha256"] != env2["hmac_sha256"], "HMAC must change on 1-bit flip")
    ensure(env["kernel_fnv64"] != env2["kernel_fnv64"], "FNV64 must change on 1-bit flip")
    ensure(akb.ROOT_TABLE_BYTES == 48, "root table must be 48 bytes (6 x 8-byte caps)")
    ensure(akb.MANIFEST_BYTES == 512, "manifest load must be 512 bytes")


def cases() -> list[Case]:
    return [
        Case("authenticated_kernel_boot_envelope", _envelope_and_layout),
    ]
