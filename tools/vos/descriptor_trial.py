# SPDX-License-Identifier: Apache-2.0
"""Independent wire and memory oracle for the [copy-once trial](../../PLAN.md#q2-wire-parser)."""

import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vos import bedrock_emission, corpus, holdfast_pin, holdfast_stage, proofenv, ring
from vos.receipts import digest_bytes
from vos.register import read_register


@dataclass(frozen=True)
class Layout:
    references: tuple[tuple[int, int], ...]
    tail: int
    deadline: bool

    @property
    def minimum(self) -> int:
        return self.tail + int(self.deadline) + 1


def _layouts(world: ring.World) -> list[Layout]:
    """Walk the packed fields in wire order, independently of the generated offsets."""
    enc = world["encoding"]
    if (not 0 < len(world["operations"]) < 256
            or any(enc[key] != 1 for key in ("direction_bytes", "content_type_bytes", "flag_set_bytes"))
            or not 0 < len(world["flags"]) < 8):
        raise ValueError("descriptor trial requires byte discriminants and spare flag bits")
    layouts = []
    for op in world["operations"]:
        cursor = 1 + enc["request_id_bytes"] + sum(field["width_bytes"] for field in op["scalars"])
        fields = []
        for _ in range(op["buffer_refs"]):
            cursor += enc["session_index_bytes"] + enc["offset_bytes"] + enc["length_bytes"]
            fields.extend(((cursor, len(world["directions"])), (cursor + 1, len(world["content_types"]))))
            cursor += 2
        layout = Layout(tuple(fields), cursor, op["deadline"])
        if layout.minimum + int(layout.deadline) + op["fill"] != world["ring"]["descriptor_size_bytes"]:
            raise ValueError(f"{op['name']}: descriptor does not fill its declared slot")
        layouts.append(layout)
    return layouts


@dataclass(frozen=True)
class Profile:
    size: int
    layouts: list[Layout]
    classes: int
    flags: int
    ok: int
    invalid: int

    @classmethod
    def load(cls, root: Path) -> Profile:
        world = ring.declaration(root)["worlds"][0]
        statuses = ring.owned(read_register(corpus.load(root))).statuses
        return cls(world["ring"]["descriptor_size_bytes"], _layouts(world),
                   len(world["deadline_classes"]), 1 << len(world["flags"]),
                   statuses.index("ok"), statuses.index("invalid"))

    def check(self, data: bytes, start: int, events: list[str]) -> int:
        """Decide from the private prefix only and enumerate the required short-circuit loads."""
        def load(index: int) -> int:
            events.append(f"H{start + index}")
            return data[index]

        if not data or (tag := load(0)) >= len(self.layouts):
            return self.invalid
        layout = self.layouts[tag]
        if len(data) < layout.minimum or any(load(i) >= bound for i, bound in layout.references):
            return self.invalid
        cursor = layout.tail
        if layout.deadline:
            present = load(cursor)
            cursor += 1
            if present > 1 or len(data) < layout.minimum + present:
                return self.invalid
            if present:
                if load(cursor) >= self.classes:
                    return self.invalid
                cursor += 1
        return self.ok if load(cursor) < self.flags else self.invalid

    def inputs(self) -> Iterator[tuple[bytes, int, int, int]]:
        """Generate valid packets, all truncations and discriminant neighbors, then change each extent."""
        for tag, layout in enumerate(self.layouts):
            for present in range(1 + int(layout.deadline)):
                n = layout.minimum + present
                data = bytearray([0xA5] * self.size)
                data[0] = tag
                fields = list(layout.references)
                if layout.deadline:
                    data[layout.tail] = present
                    if present:
                        fields.append((layout.tail + 1, self.classes))
                fields.append((n - 1, self.flags))
                for index, bound in fields:
                    data[index] = bound - 1
                packet = bytes(data)
                for count in range(n + 1):
                    yield packet, self.size, self.size, count
                for source, capacity, count in (
                        (n, n, n), (n - 1, n, n), (n, n - 1, n), (0, 0, 0),
                        (0, n, n), (n, 0, n), (self.size, self.size, self.size),
                        (self.size, self.size, self.size + 1), (self.size, self.size, 2**64 - 1)):
                    yield packet, source, capacity, count
                if layout.deadline:
                    fields.append((layout.tail, 2))
                for index, bound in fields:
                    for value in (0, bound, 255):
                        yield packet[:index] + bytes([value]) + packet[index + 1:], self.size, self.size, n
        for tag in range(len(self.layouts), 256):
            yield bytes([tag]) * self.size, self.size, self.size, self.size


@dataclass(frozen=True)
class Trial:
    bank: bytes
    src: int
    dst: int
    extent: int
    capacity: int
    count: int

    def request(self) -> bytes:
        return f"{self.src} {self.dst} {self.extent} {self.capacity} {self.count}\n".encode() + self.bank

    def outcome(self, profile: Profile, arm: str) -> tuple[list[str], bool, int, bytes]:
        bank = bytearray(self.bank)
        events: list[str] = []
        if arm != "skip_fill":
            bank[self.dst:self.dst + self.capacity] = bytes(self.capacity)
            events.extend(f"W{self.dst + i}" for i in range(self.capacity))
        fits = self.count <= min(self.extent, self.capacity)
        result = profile.invalid
        if fits:
            for i in range(self.count):
                events.extend((f"R{self.src + i}", f"W{self.dst + i}"))
                bank[self.dst + i] = bank[self.src + i] ^ int(arm == "wrong_byte")
            if self.count and arm == "repeat_read":
                events.append(f"R{self.src}")
            start = self.src if arm == "external_header" else self.dst
            length = self.capacity if arm == "use_capacity" else self.count
            result = profile.check(bytes(bank[start:start + length]), start, events)
        return events, fits, result, bytes(bank)

    def expected(self, profile: Profile, arm: str) -> bytes:
        events, fits, result, bank = self.outcome(profile, arm)
        log = "" if arm == "plain" else "".join(events)
        return f"{log}={int(fits)}/{result}/{bank.hex()}\n".encode("ascii")


def trials(profile: Profile) -> Iterator[Trial]:
    for data, extent, capacity, count in dict.fromkeys(profile.inputs()):
        for src, dst in ((1, profile.size + 2), (profile.size + 2, 1)):
            bank = bytearray([0xDB] * (2 * profile.size + 3))
            bank[src:src + profile.size] = data
            bank[dst:dst + profile.size] = bytes([0x6C]) * profile.size
            yield Trial(bytes(bank), src, dst, extent, capacity, count)


_DRIVER = r"""
_Static_assert(sizeof(unsigned long) == 8 && sizeof(uintptr_t) == 8, "64-bit host");
static int intact(const struct holdfast_span_byte *s, unsigned long base,
                  unsigned long length, int writable) {
    return s->base == base && s->cursor == base && s->length == length &&
           s->tag == 1 && s->perm_read == 1 && s->perm_write == writable;
}

int main(void) {
    unsigned long a, b, extent, capacity, n;
    while (scanf("%lu%lu%lu%lu%lu", &a, &b, &extent, &capacity, &n) == 5) {
        unsigned char bank[2 * SLOT + 3] = {0};
        if (getchar() != '\n' || fread(bank, 1, sizeof bank, stdin) != sizeof bank ||
            extent > SLOT || capacity > SLOT ||
            !((a == 1 && b == SLOT + 2) || (b == 1 && a == SLOT + 2))) {
            return 1;
        }
        struct holdfast_span_byte src = { .base=a, .cursor=a, .length=extent,
            .tag=1, .perm_read=1 };
        struct holdfast_span_byte dst = { .base=b, .cursor=b, .length=capacity,
            .tag=1, .perm_read=1, .perm_write=1 };
        observed_base = (uintptr_t)bank;
        const int fits = StageInto(bank, &dst, &src, n);
        const uintptr_t status = fits ? descriptor_check((uintptr_t)(bank + b), n) : INVALID;
        if (!intact(&src, a, extent, 0) || !intact(&dst, b, capacity, 1)) {
            return 2;
        }
        printf("=%d/%lu/", fits, (unsigned long)status);
        for (unsigned long i = 0; i < sizeof bank; ++i) {
            printf("%02x", (unsigned int)bank[i]);
        }
        putchar('\n');
    }
    return !feof(stdin) || ferror(stdin) || fflush(stdout) != 0;
}
"""
_LOAD = "_br2_load(uintptr_t a, uintptr_t sz) {"
_MUTANTS = (*holdfast_stage._CONTROLS, "external_header", "use_capacity")


def _program(profile: Profile, stage: str, header: str, arm: str) -> str:
    driver = _DRIVER
    if arm != "plain":
        stage = holdfast_stage._instrument(stage, arm)
        if header.count(_LOAD) != 1:
            raise ValueError("descriptor load helper changed")
        header = header.replace(_LOAD, _LOAD + '\n  if (sz != 1) abort();\n'
                                '  printf("H%lu", (unsigned long)(a - observed_base));')
        if arm == "external_header":
            driver = driver.replace("(bank + b)", "(bank + a)")
        if arm == "use_capacity":
            driver = driver.replace("(bank + b), n)", "(bank + b), capacity)")
    return ("\n#include <stdio.h>\n#include <stdint.h>\n#include <stdlib.h>\n"
            "static uintptr_t observed_base;\n" + stage + "\n" + header
            + f"\n#define SLOT {profile.size}UL\n#define INVALID {profile.invalid}UL\n" + driver)


def _check_output(profile: Profile, inputs: list[Trial], arm: str, output: bytes) -> None:
    lines = output.splitlines(keepends=True)
    if len(lines) != len(inputs):
        raise ValueError(f"{arm}: incomplete or extra results")
    detected = False
    for i, (item, actual) in enumerate(zip(inputs, lines, strict=True)):
        if actual != item.expected(profile, arm):
            raise ValueError(f"{arm}: unexpected result or accesses in case {i}")
        if arm in _MUTANTS and not detected:
            detected = actual != item.expected(profile, "trace")
    if arm in _MUTANTS and not detected:
        raise ValueError(f"{arm}: compiled control survived")


def checked_sources(root: Path, header: bytes, stage: bytes, receipt: bytes) -> tuple[str, str]:
    """Bind the two snapshots before instrumentation or target adaptation."""
    record = bedrock_emission.records(root / "tools/bedrock2-lowering/DIGESTS.md")
    if record.get("descriptor_check.c") != (digest_bytes(header), len(header), header.count(b"\n")):
        raise ValueError("descriptor C differs from the reviewed emission")
    revision = holdfast_pin.load_pin(root)["revision"]
    code = holdfast_stage.checked_lowering(root, receipt, stage, revision=revision)
    return code, header.decode()


def run(root: Path, header: bytes, stage: bytes, receipt: bytes) -> dict[str, Any]:
    """Run native C only after checking both emissions, without retaining either source."""
    code, decoder = checked_sources(root, header, stage, receipt)
    profile = Profile.load(root)
    inputs = list(trials(profile))
    requests = b"".join(item.request() for item in inputs)
    hashes = {}
    lane = proofenv.lane_root(proofenv.lane_of(root))
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=lane) as work:
        source, exe = Path(work) / "trial.c", Path(work) / "trial"
        for arm in ("plain", "trace", *_MUTANTS):
            source.write_text(_program(profile, code, decoder, arm), encoding="utf-8")
            subprocess.run(["cc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                            "-fsanitize=address,undefined", "-fno-sanitize-recover=all", str(source), "-o", str(exe)],
                           check=True, timeout=60, cwd=work)
            observed = subprocess.run([str(exe)], input=requests, stdout=subprocess.PIPE, check=True,
                                      timeout=60, cwd=work).stdout
            _check_output(profile, inputs, arm, observed)
            hashes[arm] = digest_bytes(observed)
    return {"scope": "native-staged-descriptor", "cases": len(inputs), "killed": list(_MUTANTS),
            "descriptor_sha256": digest_bytes(header), "stage_sha256": digest_bytes(stage),
            "receipt_sha256": digest_bytes(receipt), "requests_sha256": digest_bytes(requests),
            "transcripts_sha256": hashes}
