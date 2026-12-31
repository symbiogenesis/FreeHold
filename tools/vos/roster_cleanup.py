# SPDX-License-Identifier: Apache-2.0
"""Observe privileged copies through the [scalar handoffs](roster_roots.py#inspect)."""

from dataclasses import replace
from typing import TYPE_CHECKING, Any

from vos import boot, image, trace
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

    from vos import storage_resident_join


class Observer:
    """Follow the actual tagged slot writes, reloads and erasures in one trace."""

    def __init__(self, storage: int, kernel: int | None = None) -> None:
        self.slots = {storage + 80: "storage_data", storage + 88: "storage_sentry"}
        if kernel is not None:
            self.slots.update({kernel: "kernel_data", kernel + 96: "kernel_sentry"})
        self.rows: dict[str, dict[str, int]] = {}
        self.order = self.pc = -1

    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        if kind == "I" and order is not None:
            self.order, self.pc = order, fields[0]
        elif kind in ("R", "W"):
            address, width, tag, bits = fields
            name = self.slots.get(address & ~7)
            if name is None:
                return
            if address % 8 or width != 8 or self.order < 0:
                raise ValueError(f"partial or unissued access to {name}")
            row = self.rows.get(name)
            if row is None:
                if kind != "W" or tag != 1:
                    raise ValueError(f"missing tagged installation in {name}")
                self.rows[name] = {"address": address, "bits": bits, "store_pc": self.pc, "store": self.order}
            elif "clear" in row:
                raise ValueError(f"access after clearing {name}")
            elif kind == "R":
                if tag != 1 or bits != row["bits"] or self.order <= row["store"]:
                    raise ValueError(f"wrong privileged reload in {name}")
                row.update(load_pc=self.pc, load=self.order)
            elif "load" not in row or tag or bits or self.order <= row["load"]:
                raise ValueError(f"privileged slot overwritten before reload or not cleared in {name}")
            else:
                row.update(clear_pc=self.pc, clear=self.order)

    def finish(self) -> dict[str, dict[str, int]]:
        if set(self.rows) != set(self.slots.values()) or any("clear" not in row for row in self.rows.values()):
            raise ValueError("incomplete privileged slot cleanup")
        if "kernel_data" in self.rows and (
                self.rows["kernel_data"]["bits"] != self.rows["storage_data"]["bits"]
                or max(self.rows[name]["clear"] for name in ("kernel_data", "kernel_sentry"))
                >= min(self.rows[name]["store"] for name in ("storage_data", "storage_sentry"))):
            raise ValueError("root identity or handoff order differs")
        return self.rows


def reconcile(handoffs: dict[str, Any], rows: dict[str, dict[str, int]],
              transfers: list[tuple[str, int]]) -> None:
    """Match observed orders and physical locations to independently decoded adapter sites."""
    if [name for name, _ in transfers] != ["kernel", "storage", "copy"]:
        raise ValueError("privileged transfer order differs")
    (_, kernel), (_, storage), (_, copy) = transfers
    if (set(rows) != {"kernel_data", "kernel_sentry", "storage_data", "storage_sentry"}
            or rows["kernel_data"]["bits"] != rows["storage_data"]["bits"]):
        raise ValueError("privileged observation population differs")
    for stage, edge, start, end in (("kernel", "kernel_to_storage", kernel, storage),
                                    ("storage", "storage_to_copy", storage, copy)):
        for role in ("data", "sentry"):
            row = rows[stage + "_" + role]
            if (any(type(value) is not int for value in row.values())
                    or not start < row["store"] < row["load"] < row["clear"] < end
                    or any(row[k] != handoffs[edge][role][k]
                           for k in ("address", "store_pc", "load_pc", "clear_pc"))):
                raise ValueError(f"privileged observation differs for {stage} {role}")


def _control(sections: tuple[image.FixedSection, ...], tohost: int) -> bytes:
    """Keep every installed instruction and replace just the provisioning fixture."""
    regions = {s.name: s for s in sections}
    key = regions[".storage.fixture"]
    if not any(key.data):
        raise ValueError("missing positive storage fixture")
    empty = replace(key, data=bytes(len(key.data)))
    loads = tuple(empty if s is key else s for s in sections)
    return image.elf_bytes(loads, {"tohost": (".copy.data", tohost)}, regions[".storage.switch"].addr)


def check_refusal(sections: tuple[image.FixedSection, ...], tohost: int, handoffs: dict[str, Any],
                  record: dict[str, Any]) -> None:
    """Recreate the independent refusal image and match its stores to the successful adapter."""
    edge = handoffs["storage_to_copy"]
    slots = record["slots"]
    if (record["signed"] is not False or record["htif_exit"] != 91
            or record["entry"] != handoffs["kernel_to_storage"]["target"]
            or record["clear_pc"] != edge["failure_clear"]
            or record["expected"]["image_sha256"] != digest_bytes(_control(sections, tohost))
            or set(slots) != {"storage_data", "storage_sentry"}):
        raise ValueError("wrong storage refusal image or exit")
    for role in ("data", "sentry"):
        row = slots["storage_" + role]
        if (not 0 < row["store"] < record["refused"] < row["load"] < row["clear"]
                < record["clear_order"] < record["published"] < record["expected"]["retired"]
                or any(row[k] != edge[role][k] for k in ("address", "store_pc", "load_pc", "clear_pc"))):
            raise ValueError("storage refusal cleanup differs from installed sites")


def refusal(directory: Path, simulator: Path, profile: bytes, product: storage_resident_join.Product,
            sections: tuple[image.FixedSection, ...], tohost: int) -> dict[str, Any]:
    """Start the installed storage adapter directly with an unprovisioned test fixture."""
    regions = {s.name: s for s in sections}
    blob = _control(sections, tohost)
    executable = image.ExecutableImage(tuple((s.addr, s.data) for s in sections if s.executable))
    slots = Observer(regions[".storage.private"].addr)
    failed = product.symbols["storage.switch.advance"][1] + 4
    refused = product.symbols["storage.switch.refuse"][1]
    registers: dict[int, tuple[int, int]] = {}
    cleared: dict[int, int] = {}
    visits: list[int] = []
    published: list[int] = []

    def feed(line: str) -> None:
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            return
        kind, order, fields, _ = parsed
        slots.feed(kind, order, fields)
        if kind == "I":
            if slots.pc == refused:
                visits.append(slots.order)
            if slots.pc == failed:
                for reg, name in ((1, "storage_data"), (6, "storage_sentry")):
                    if registers.get(reg) != (1, slots.finish()[name]["bits"]):
                        raise ValueError("missing live authority before storage failure clear")
        elif kind == "X":
            reg, tag, bits = fields
            registers[reg] = tag, bits
            if slots.pc == failed and reg in (1, 6) and (tag, bits) == (0, 0):
                cleared[reg] = slots.order
        elif kind == "W" and fields[0] == tohost:
            if (fields != (tohost, 8, 0, (91 << 1) | 1) or any(registers.get(r) != (0, 0) for r in (1, 6))
                    or set(cleared) != {1, 6} or not visits or not visits[0] < cleared[1] == cleared[6] < slots.order):
                raise ValueError("storage failure reported before register cleanup")
            published.append(slots.order)

    path, config, console = (directory / name for name in ("refusal.elf", "refusal.json", "refusal.log"))
    path.write_bytes(blob)
    config.write_bytes(profile)
    command = [str(simulator), "--config", str(config), "--trace-commit", "--terminal-log", str(console),
               "--inst-limit", "1000000", str(path)]
    run = boot.boot_image(command, console, {product.entry: "switch", product.crypto_entry: "crypto",
                          product.storage_entry: "storage", regions[".copy.switcher"].addr: "copy"},
                          tohost, 120, cwd=directory, image_word=executable.word, strict_trace=True, line_observer=feed)
    result = run.projection
    if (run.timed_out or run.returncode != 1 or run.console or result.console or result.trace_finding is not None
            or result.instruction_findings or result.htif_exit != 91 or boot.verdict_code(result.verdict) != 91
            or result.events != ["ENTER switch", "ENTER crypto", "HTIF 0 8 00000000000000B7", "EXIT 91"]
            or len(visits) != 1 or len(published) != 1 or path.read_bytes() != blob or config.read_bytes() != profile):
        raise ValueError(f"unexpected storage refusal: {result.events}, {result.verdict}")
    return {"signed": False, "entry": product.entry, "htif_exit": result.htif_exit, "slots": slots.finish(),
            "refused": visits[0], "clear_pc": failed, "clear_order": cleared[1], "published": published[0],
            "expected": boot.expected_block(run, digest_bytes(blob))}
