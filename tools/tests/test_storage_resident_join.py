# SPDX-License-Identifier: Apache-2.0
"""Controls for the [live storage import adapter](../vos/storage_resident_join.py)."""

from collections.abc import Callable

from tests.harness import TOOLS, Case, ensure
from vos import image
from vos import storage_resident_join as resident

_ROOT = TOOLS.parent


def _refuses(action: Callable[[], object], text: str) -> None:
    try:
        action()
    except ValueError as exc:
        ensure(text in str(exc), f"wrong rejection: {exc}")
    else:
        raise AssertionError(f"accepted {text}")


def _imports() -> None:
    raw = """.text
test:
 cjal cra, vos_crypto_core_domain_binding
 cjal cra, vos_crypto_core_domain_binding
 cjal cra, vos_crypto_core_keyed_digest
.globl vos_crypto_core_domain_binding
vos_crypto_core_domain_binding:
 transcript_only
.globl vos_crypto_core_keyed_digest
vos_crypto_core_keyed_digest:
 transcript_only
.globl vos_storage_typed_lookup
vos_storage_typed_lookup:
 ret
resident_entry:
 ret
"""
    source = (_ROOT / "components/storage/test/resident_imports.s").read_text(encoding="utf-8")
    linked = resident._client_stream(raw, source)
    ensure("transcript_only" not in linked, "transcript code survived")
    client = resident._assemble(linked, 0x80620000)
    ensure("resume_digest" in client.symbols and "resume_binding" in client.symbols,
           "missing sentry return links")
    _refuses(lambda: resident._client_stream(raw.replace(" cjal", " call"), source), "call sites")
    _refuses(lambda: resident._client_stream(raw.replace(" transcript_only", ".globl other"), source),
             "transcript definitions")
    _refuses(lambda: resident._client_stream(raw + raw, source), "ambiguous storage imports")


def _windows() -> None:
    core, rows = resident._rows(_ROOT)
    ensure(len(rows) == 4 and rows[1][:39] == rows[3][:39] and rows[1][196:228] != rows[3][196:228],
           "new versions are not domain-separated")
    base = 0x80600000
    sections = (image.FixedSection(".storage.fixture", base + resident._KEYS, core),
                image.FixedSection(".storage.switch", base, bytes(8), executable=True))
    product = resident.Product(base, base + 0x10000, base + 0x20000, sections, {}, rows, "", "")
    seen = resident.Observer(product)
    seen.feed("I", 1, (base, 0))
    _refuses(lambda: seen.feed("I", 3, (base + 4, 0)), "instruction order")
    _refuses(lambda: seen.feed("I", 2, (base + 4, 1)), "loaded word")
    _refuses(seen.finish, "incomplete protected storage trace")
    _refuses(lambda: seen.feed("R", None, (base + resident._KEYS, 4, 0, 0)), "slot access")
    seen.slot = 0
    seen.bank = base + resident._BANK
    private = seen.bank + resident._SERVICES + 2048
    output = private + 96
    seen.registers = {10: (0, private), 11: (0, output), 12: (0, output), 13: (0, 0), 14: (0, 1)}
    seen._window(2)
    seen.feed("W", None, (private - 4, 4, 0, 1))
    seen.feed("W", None, (private, 4, 0, 1))
    seen.feed("W", None, (output, 1, 0, 7))
    ensure((seen.common, seen.private, seen.output) == (1, 1, [(0, 7)]), "resident writer attribution")
    _refuses(lambda: seen.feed("W", None, (private - 4, 8, 0, 1)), "undeclared resident write")
    _refuses(lambda: seen.feed("W", None, (output + resident._BANK, 1, 0, 7)), "undeclared resident write")
    seen.registers[14] = (0, 0)
    _refuses(lambda: seen._window(3), "wrong resident payload")


def cases() -> list[Case]:
    return [Case("resident_import_linkage", _imports), Case("resident_window_attribution", _windows)]
