# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for [r3_boot_compare.py](../vos/r3_boot_compare.py)."""

from collections.abc import Callable

from tests.harness import TOOLS, Case, ensure
from vos import image, r3_boot_compare
from vos.r3_boot_compare import R3CompareError

_ROOT = TOOLS.parent

_SAMPLE_FRAME = (
    "vos-rtl-rvfi 2 0000000000000000\n"
    "P 0000000000000000 0000000080000000 0000000080000004 00000013 0 0\n"
    "U 4F\n"
    "P 0000000000000001 0000000080001000 0000000080001004 00000013 0 0\n"
    "U 4B\n"
    "H 0000000000000001\n"
    "E 2 0\n"
)


def _expect_refusal(fn: Callable[[], object], fragment: str) -> None:
    try:
        fn()
    except R3CompareError as error:
        ensure(fragment in str(error), f"expected {fragment!r}, got: {error}")
        return
    raise AssertionError(f"expected R3CompareError containing {fragment!r}")


def _readback_and_compare() -> None:
    fixture = r3_boot_compare.load_fixture_expected(_ROOT)
    ensure(fixture["events"] == 10 and fixture["retired"] == 51, "fixture expectation changed")

    elf = image.elf_bytes(
        [image.FixedSection(".text.fw", 0x80000000, b"\x13\x00\x00\x00", executable=True),
         image.FixedSection(".text.kern", 0x80001000, b"\x13\x00\x00\x00", executable=True)],
        {"fw._start": (".text.fw", 0x80000000), "kern._start": (".text.kern", 0x80001000)},
        0x80000000,
    )
    readback = {0x80000000: b"\x13\x00\x00\x00", 0x80001000: b"\x13\x00\x00\x00"}
    ensure(r3_boot_compare.verify_elf_readback(elf, readback) == r3_boot_compare.sha256_hex(elf), "readback")

    entries = {0x80000000: "fw", 0x80001000: "kern"}
    digest = r3_boot_compare.digest_from_ext_frame(elf, _SAMPLE_FRAME, entries)
    expected = {
        "image_sha256": digest.image_sha256,
        "console_sha256": digest.console_sha256,
        "event_sha256": digest.event_sha256,
        "events": digest.events,
        "trace_digest": digest.trace_digest,
        "retired": digest.retired,
        "htif_exit": 0,
    }
    verdict = r3_boot_compare.compare_with_expected(digest, expected)
    ensure(verdict["matched"] is True and verdict["curated_core_attached"] is False, "compare verdict")

    # 1. Modified ELF readback byte refused.
    bad_rb = dict(readback)
    bad_rb[0x80000000] = b"\x14\x00\x00\x00"
    _expect_refusal(lambda: r3_boot_compare.verify_elf_readback(elf, bad_rb), "readback mismatch")

    # 2. Missing segment readback refused.
    _expect_refusal(lambda: r3_boot_compare.verify_elf_readback(elf, {0x80000000: b"\x13\x00\x00\x00"}),
                    "missing RTL readback")

    # 3. Altered console byte refused.
    bad_console = r3_boot_compare.digest_from_ext_frame(
        elf, _SAMPLE_FRAME.replace("U 4B", "U 58"), entries)
    _expect_refusal(lambda: r3_boot_compare.compare_with_expected(bad_console, expected), "console_sha256")

    # 4. Reordered events / trace refused.
    swapped = (
        "vos-rtl-rvfi 2 0000000000000000\n"
        "P 0000000000000000 0000000080001000 0000000080001004 00000013 0 0\n"
        "U 4F\n"
        "P 0000000000000001 0000000080000000 0000000080000004 00000013 0 0\n"
        "U 4B\n"
        "H 0000000000000001\n"
        "E 2 0\n"
    )
    bad_order = r3_boot_compare.digest_from_ext_frame(elf, swapped, entries)
    _expect_refusal(lambda: r3_boot_compare.compare_with_expected(bad_order, expected), "event_sha256")

    # 5. Missing HTIF exit refused.
    _expect_refusal(
        lambda: r3_boot_compare.digest_from_ext_frame(
            elf, _SAMPLE_FRAME.replace("H 0000000000000001\n", ""), entries),
        "HTIF tohost exit",
    )

    # 6. Truncated trace refused.
    try:
        r3_boot_compare.digest_from_ext_frame(elf, _SAMPLE_FRAME.replace("E 2 0\n", ""), entries)
    except ValueError:
        pass
    else:
        raise AssertionError("truncated frame must be refused")


def cases() -> list[Case]:
    return [
        Case("r3_boot_readback_and_compare", _readback_and_compare),
    ]
