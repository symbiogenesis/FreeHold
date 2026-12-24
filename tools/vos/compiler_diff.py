# SPDX-License-Identifier: Apache-2.0
"""Reusable purecap compiler differential harness and finite comparison decisions.

The compiler, assembler, image, trace and output-encoding operations live here.
`vos.cli.compiler_diff` owns command parsing, orchestration and presentation.
"""

import functools
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from vos import asm, dialect, image, trace
from vos.dialect import AsmError
from vos.jsonc import Json

# The harness's stack: a region of the data section sized for the small programs the
# generator writes rather than for a component, derived to a capability off the store-side
# root the way every corpus member derives its authority (R-15-001c).
STACK_BYTES: Final = 16384

# Where a trap's cause lands in the HTIF exit code. `main`'s return occupies the byte below
# it, so the two readings of one code cannot collide.
TRAP_BASE: Final = 0x100

# The same bound `run.py model corpus` runs a member under.
INST_LIMIT: Final = 1_000_000
COMPILE_TIMEOUT: Final = 120
RUN_TIMEOUT: Final = 60

# The declared output encoding's name, carried by every record so that a comparator handed
# a file from some other tool refuses it by name rather than reading a field that is not
# there as a zero.
ENCODING: Final = "vos-component-output/1"

MASK64: Final = (1 << 64) - 1


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# =====================================================================================
# The scan: what the in-tree assembler refuses in an emitted stream, by name and by line
# =====================================================================================


@dataclass(frozen=True)
class Refusal:
    """One line of an emitted assembly stream rejected by the in-tree assembler.

    `kind` is one of `mnemonic`, `directive`, `section`, `label` (numeric local label),
    `relocation` (`%pcrel_hi(...)`-style operator, unsupported under absolute layout
    R-15-002b, R-15-036l), `operand`, `symbol` (missing `main`), or `layout`. `line` is
    1-based in the emitted stream, or 0 for whole-stream/layout refusals.
    """

    kind: str
    name: str
    line: int
    detail: str = ""


_LABEL_RE = re.compile(r"([A-Za-z_.$][A-Za-z_.$0-9]*)\s*:")
_NUMERIC_LABEL_RE = re.compile(r"(\d+)\s*:")
_RELOCATION_RE = re.compile(r"%[A-Za-z_]+\(")
_ASM_ERROR_RE = re.compile(r"^(.*?):(\d+): (.*)$", re.DOTALL)


def normalize(stream: str) -> str:
    """Replace tabs with spaces so CompCert's tab-separated mnemonics parse cleanly."""
    return stream.replace("\t", " ")


def _split(raw: str) -> tuple[list[str], str]:
    """Split a line into leading labels (including numeric labels with `:`) and comment-stripped body."""
    text = raw.split("#", 1)[0].split("//", 1)[0].strip()
    labels: list[str] = []
    while text:
        label = _LABEL_RE.match(text) or _NUMERIC_LABEL_RE.match(text)
        if not label:
            break
        labels.append(label.group(1) + (":" if label.re is _NUMERIC_LABEL_RE else ""))
        text = text[label.end():].strip()
    return labels, text


def _head(raw: str) -> tuple[str, str] | None:
    """Return `(mnemonic_or_directive, operands)` for `raw`, or `None` if empty."""
    _, text = _split(raw)
    if not text:
        return None
    head, _, rest = text.partition(" ")
    return head.lower(), rest.strip()


def _directive_refusal(head: str, rest: str, number: int) -> Refusal | None:
    """Test whether `asm.Assembler` accepts a standalone directive line."""
    try:
        asm.Assembler(f"{head} {rest}".strip(), "stream")
    except AsmError as exc:
        message = str(exc).partition(": ")[2] or str(exc)
        if message.startswith("no directive"):
            return Refusal("directive", head, number)
        if message.startswith("no section"):
            return Refusal("section", rest.partition(",")[0].strip(), number)
        return Refusal("operand", head, number, message)
    return None


def refusals(stream: str) -> list[Refusal]:
    """Return pre-layout refusals in `stream` (numeric labels, relocations, directives, unknown mnemonics)."""
    found: list[Refusal] = []
    for number, raw in enumerate(normalize(stream).splitlines(), 1):
        labels, text = _split(raw)
        found += [Refusal("label", label, number) for label in labels if label[0].isdigit()]
        found += [Refusal("relocation", found_at.group()[:-1], number)
                  for found_at in _RELOCATION_RE.finditer(text)]
        parsed = _head(raw)
        if parsed is None:
            continue
        head, rest = parsed
        if head.startswith("."):
            refused = _directive_refusal(head, rest, number)
            if refused is not None:
                found.append(refused)
        elif head not in asm.PSEUDOS and head not in dialect.TABLE:
            found.append(Refusal("mnemonic", head, number))
    return found


def _defines_main(stream: str) -> bool:
    return any("main" in _split(raw)[0] for raw in stream.splitlines())


# =====================================================================================
# The harness, and assembling a stream under it
# =====================================================================================

_SETUP: Final = f"""\
        .text
        .globl _start
_start:
        cmove   c4, c1
        la      c9, __vos_handler
        cspecialrw cnull, mtcc, c9
        li      t0, __vos_stack
        csetaddr csp, c4, t0
        li      t1, {STACK_BYTES}
__vos_stack_bounds:
        csetbounds csp, csp, t1
        li      t1, 0xFFE
        candperm csp, csp, t1
        li      t0, __vos_stack_top
        csetaddr csp, csp, t0
        call    main
"""

PROLOGUE: Final = f"""\
# The M1.2f driver's harness around an emitted stream. Every authority is derived off the
# store-side root (R-15-001c). c4 is reserved by the selected scalar ABI; c8, like every
# allocatable register, can be overwritten by main. Clearing expanded permission bit 0
# removes globality while retaining root_data_cap's store-local stack shape.
{_SETUP}\
        beqz    a0, __vos_pass
        andi    gp, a0, 0xFF
        bnez    gp, __vos_fail
        li      gp, 0xFF
__vos_fail:
        slli    t0, gp, 1
        ori     t0, t0, 1
        j       __vos_exit
__vos_pass:
        li      t0, 1
__vos_exit:
        li      t1, tohost
        csetaddr c31, c4, t1
        sd      t0, 0(c31)
__vos_halt:
        j       __vos_halt
__vos_handler:
        csrr    t0, mcause
        andi    t0, t0, 0xFF
        ori     gp, t0, 0x100
        j       __vos_fail
# --- the emitted stream follows ---
"""

# HTIF's terminal device: device 1, command 1, the byte in the payload (the `htif_store`
# clause of model/model/sys/platform.sail), which the emulator writes to its terminal log.
HTIF_PUTCHAR: Final = (1 << 56) | (1 << 48)


def _htif_write_assembly(text: str) -> str:
    return "".join(f"        li      t0, {HTIF_PUTCHAR | ord(ch):#x}\n"
                   f"        sd      t0, 0(c31)\n" for ch in text)


COMPONENT_PROLOGUE: Final = f"""\
# The M1.2f driver's component harness: the same setup, then main's result read as one
# boolean the way tools/wasm-oracle/run_demo.mjs reads the Wasm module's. main returns 0
# for true; the harness prints true or false on the HTIF console and exits 0 or 1, the
# host runner's process status for the same answer. A trap exits with 0x100 | mcause
# and prints nothing.
{_SETUP}\
        li      t1, tohost
        csetaddr c31, c4, t1
        beqz    a0, __vos_true
{_htif_write_assembly("false" + chr(10))}\
        li      t0, 3
        j       __vos_exit
__vos_true:
{_htif_write_assembly("true" + chr(10))}\
        li      t0, 1
__vos_exit:
        sd      t0, 0(c31)
__vos_halt:
        j       __vos_halt
__vos_handler:
        csrr    t0, mcause
        andi    t0, t0, 0xFF
        ori     t0, t0, 0x100
        slli    t0, t0, 1
        ori     t0, t0, 1
        li      t1, tohost
        csetaddr c31, c4, t1
        j       __vos_exit
# --- the emitted stream follows ---
"""

EPILOGUE: Final = f"""\
# --- the emitted stream ends ---
        .data
        .align  3
tohost:
        .dword  0
        .align  8
__vos_stack:
        .space  {STACK_BYTES}
__vos_stack_top:
"""

# Where the stream's first line sits in the program harness's composite, so a layout-time
# refusal can be named by the stream's own line.
STREAM_OFFSET: Final = PROLOGUE.count("\n")


def compose(stream: str, prologue: str = PROLOGUE) -> str:
    """The composite the assembler is handed: the harness around the normalized stream."""
    body = normalize(stream)
    if body and not body.endswith("\n"):
        body += "\n"
    return prologue + body + EPILOGUE


def assemble(stream: str, name: str, elf: Path,
             prologue: str = PROLOGUE) -> tuple[list[Refusal], int]:
    """Assemble `stream` under the harness into `elf`.

    Returns the refusals found and the image's byte count; the image is written only where
    the list is empty. The scan runs first so that a stream the dialect refuses is reported
    whole rather than at its first refused line, and the layout runs second so that an
    operand the parser could not decide alone is still named by its line.
    """
    found = refusals(stream)
    if found:
        return found, 0
    if not _defines_main(stream):
        return [Refusal("symbol", "main", 0, "the stream defines no `main`")], 0
    assembler = asm.Assembler(compose(stream, prologue), name)
    try:
        sections, symbols, entry = assembler.assemble()
    except AsmError as exc:
        return [_layout_refusal(exc, stream, prologue.count("\n"))], 0
    text = sum(len(s.data) for s in sections if s.name == ".text")
    if text > asm.DATA_BASE - asm.TEXT_BASE:
        return [Refusal("layout", ".text", 0,
                        f"{text} bytes of text reach the data section at "
                        f"{asm.DATA_BASE:#x}")], 0
    image.write_elf(elf, sections, symbols, entry)
    return [], sum(len(s.data) for s in sections)


def _layout_refusal(exc: AsmError, stream: str, offset: int) -> Refusal:
    """An assembler diagnostic over the composite, named by the stream's own line;
    `offset` is the line count of the harness prologue ahead of the stream."""
    message = str(exc)
    matched = _ASM_ERROR_RE.match(message)
    if matched is None:
        return Refusal("operand", "?", 0, message)
    number = int(matched.group(2)) - offset
    message = matched.group(3)
    lines = normalize(stream).splitlines()
    if 1 <= number <= len(lines):
        parsed = _head(lines[number - 1])
        return Refusal("operand", parsed[0] if parsed else "?", number, message)
    # Outside the stream is the harness, and a harness that does not assemble is this
    # driver's defect rather than the stream's; it is still reported and never raised,
    # because a run's report is the artifact and a traceback is not one.
    return Refusal("operand", "harness", 0, f"line {matched.group(2)} of the composite: "
                                            f"{message}")


# =====================================================================================
# The compiler, and the emulator
# =====================================================================================


@dataclass(frozen=True)
class PreprocessingResult:
    """The exact self-contained translation unit handed to both compiler readings.

    `.c` runs through this compiler's `-E` in its source directory, preserving relative
    includes. `.i` is already preprocessed and is copied byte for byte. The digest binds
    the effective transitive include closure, not a separately guessed include list.
    """

    argv: tuple[str, ...]
    cwd: str
    exit_code: int
    diagnostics: str
    path: Path
    source_sha256: str
    sha256: str


def preprocess_c(ccomp: list[str], source: Path, fresh: Path,
                 timeout: int = COMPILE_TIMEOUT) -> PreprocessingResult:
    source, fresh = source.resolve(), fresh.resolve()
    fresh.mkdir(parents=True, exist_ok=True)
    unit = fresh / f"{source.stem}.i"
    argv = (*ccomp, "-E", source.name, "-o", str(unit))
    digest = ""
    try:
        raw = source.read_bytes()
        digest = _sha256(raw)
        if source.suffix == ".i":
            if source != unit:
                unit.write_bytes(raw)
            return PreprocessingResult((), str(source.parent), 0, "already preprocessed",
                                unit, digest, digest)
        unit.unlink(missing_ok=True)
        done = subprocess.run(argv, cwd=source.parent, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
        diagnostics = (done.stderr + done.stdout).strip()[:600]
        if done.returncode != 0 or not unit.is_file():
            return PreprocessingResult(argv, str(source.parent), done.returncode,
                                diagnostics or "preprocessor wrote nothing", unit, digest, "")
        if source.read_bytes() != raw:
            return PreprocessingResult(argv, str(source.parent), -1,
                                "source changed during preprocessing", unit, digest, "")
        return PreprocessingResult(argv, str(source.parent), 0, diagnostics, unit, digest,
                            _sha256(unit.read_bytes()))
    except subprocess.TimeoutExpired:
        diagnostics = f"preprocessor had no exit within {timeout}s"
    except (OSError, ValueError) as err:
        diagnostics = f"could not preprocess: {err}"
    return PreprocessingResult(argv, str(source.parent), -1, diagnostics, unit, digest, "")


@dataclass(frozen=True)
class CompilationResult:
    """Command, diagnostics and assembly output from one `ccomp -S` invocation."""

    argv: tuple[str, ...]
    exit_code: int
    diagnostics: str
    stream: str | None
    stream_sha256: str
    lines: int
    preprocessed: PreprocessingResult


def compile_c(ccomp: list[str], source: Path, fresh: Path,
              timeout: int = COMPILE_TIMEOUT) -> CompilationResult:
    """Run `ccomp -S` over one source in `fresh`, a directory holding nothing else.

    The source is preprocessed once and the resulting `.i` compiled there. This directory is
    not an OS sandbox. Remove any previous assembly first, so a reused --keep directory
    cannot supply a successful invocation that wrote nothing with stale output, and any
    partial assembly an interrupted run left, because the typed route creates that file
    exclusively and would refuse a rerun over it. The argv records the compiler's path
    and two names relative to this directory. Preprocessing has its own recorded cwd.
    """
    fresh = fresh.resolve()
    fresh.mkdir(parents=True, exist_ok=True)
    out = fresh / f"{source.stem}.s"
    out.unlink(missing_ok=True)
    out.with_name(f"{out.name}.partial").unlink(missing_ok=True)
    prepared = preprocess_c(ccomp, source, fresh, timeout)
    argv = [*ccomp, "-S", prepared.path.name, "-o", out.name]
    if not prepared.sha256:
        return CompilationResult(tuple(argv), prepared.exit_code, prepared.diagnostics, None, "", 0, prepared)
    diagnostics = ""
    exit_code = -1
    try:
        done = subprocess.run(argv, cwd=fresh, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        diagnostics = f"no exit within {timeout}s"
    except OSError as err:
        diagnostics = f"could not run: {err}"
    else:
        exit_code = done.returncode
        diagnostics = (done.stderr + done.stdout).strip()[:600]
    try:
        if _sha256(prepared.path.read_bytes()) != prepared.sha256:
            return CompilationResult(tuple(argv), -1, "preprocessed input changed during compilation",
                            None, "", 0, prepared)
    except (OSError, ValueError) as err:
        return CompilationResult(tuple(argv), -1, str(err), None, "", 0, prepared)
    if exit_code != 0 or not out.is_file():
        return CompilationResult(tuple(argv), exit_code, diagnostics or "(wrote nothing)", None, "", 0, prepared)
    raw = out.read_bytes()
    stream = raw.decode("utf-8", errors="replace")
    return CompilationResult(tuple(argv), 0, diagnostics, stream, _sha256(raw), len(stream.splitlines()), prepared)


@dataclass(frozen=True)
class EmulatorRun:
    """HTIF verdict, commit trace summary and terminal output from one emulator run."""

    verdict: str
    code: int | None
    record_count: int
    trace_digest: str
    cap_roundtrip: bool
    emitted: bytes
    detail: str


_FAILURE_RE = re.compile(r"FAILURE: (\d+)")


def htif_verdict(emulator_output: str, returncode: int) -> tuple[str, int | None, str]:
    """Read the emulator's output back as the program's own verdict.

    The exit code is what the program left in the harness's `gp`, on the corpus's own
    convention; the harness puts `main`'s return below `TRAP_BASE` and a trap's cause at or
    above it. An emulator that printed neither line gave no verdict, and a trap loop is
    that case named, because it is what a fault inside the handler itself looks like.
    """
    failed = _FAILURE_RE.search(emulator_output)
    if failed:
        code = int(failed.group(1))
        if code >= TRAP_BASE:
            return "trap", code, f"HTIF {code}: cause {code - TRAP_BASE} reached the handler"
        return "fail", code, f"HTIF {code}: main returned {code}"
    if returncode == 0 and re.search(r"^SUCCESS\s*$", emulator_output, re.MULTILINE):
        return "pass", 0, "HTIF 0"
    if "trap loop" in emulator_output:
        return "no-verdict", None, "the emulator detected a trap loop"
    return "no-verdict", None, f"rc={returncode}, no HTIF verdict"


def cap_roundtrip(records: list[str]) -> bool:
    """Find a stored capability read back intact in normalized commit records.

    R-15-203's capability granule is eight bytes. Every write touching a candidate's
    granule invalidates it, including an ordinary byte store or a block zeroing. A new
    aligned tagged capability write can then supply a fresh candidate. Malformed memory
    records cannot be skipped because a skipped write could hide an intervening change.
    """
    written: dict[int, str] = {}
    for record in records:
        parts = record.split()
        if not parts or parts[0] not in ("W", "R"):
            continue
        if trace.COMMIT_RE.fullmatch(record) is None:
            return False
        address, width = int(parts[1], 16), int(parts[2])
        if width <= 0 or len(parts[4]) != width * 2:
            return False
        capability = width == 8 and address % 8 == 0 and parts[3] == "1"
        if parts[0] == "W":
            for granule in range(address // 8, (address + width - 1) // 8 + 1):
                written.pop(granule * 8, None)
            if capability:
                written[address] = parts[4]
        elif capability and written.get(address) == parts[4]:
            return True
    return False


def run_image(simulator: list[str], profile: Path, elf: Path, workdir: Path,
              timeout: int = RUN_TIMEOUT, inst_limit: int = INST_LIMIT) -> EmulatorRun:
    """Run one image the way `run.py model corpus` runs a member, plus the terminal log.

    The commit trace is read off the merged streams by shape, as the corpus runner reads
    it; the terminal log is the HTIF console, which is where a component's emitted bytes
    land, and it is a file rather than the console so that the emulator's own lines and
    the trace never mix with them.
    """
    terminal_log = workdir / f"{elf.stem}.term"
    terminal_log.unlink(missing_ok=True)
    argv = [*simulator, "--config", str(profile), "--trace-commit",
            "--inst-limit", str(inst_limit), "--terminal-log", str(terminal_log), str(elf)]
    try:
        done = subprocess.run(argv, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return EmulatorRun("no-verdict", None, 0, "", False, b"",
                   f"no HTIF write within {timeout}s")
    except OSError as err:
        return EmulatorRun("no-verdict", None, 0, "", False, b"", f"the emulator could not run: {err}")
    emulator_output = done.stdout + done.stderr
    records = trace.normalize_commit(emulator_output.splitlines())
    emitted = terminal_log.read_bytes() if terminal_log.is_file() else b""
    verdict, code, detail = htif_verdict(emulator_output, done.returncode)
    if verdict == "pass" and not records:
        verdict, code, detail = "no-verdict", None, "HTIF 0 without a commit trace"
    return EmulatorRun(verdict, code, len(records), trace.digest(records), cap_roundtrip(records),
               emitted, detail)


# =====================================================================================
# The generator: small FP-free C programs in the selected scalar source profile
# =====================================================================================


@dataclass(frozen=True)
class Program:
    """One input: its name, the pattern it exercises, its text, how many checks it
    carries, and what `main` is expected to return.

    Each check returns its own number from `main` on the corpus's convention that a
    failure names the check. `expected_exit_code` is 0 for an ordinary program and, for a perturbed
    one, the number of the check whose expected constant was moved off by one, so the
    campaign's negative control names the check it must fail at. `narrowed_bytes` is the byte
    length of the one local the program narrows through the plan-bound `csetbounds`
    primitive, or 0 where it narrows nothing."""

    name: str
    pattern: str
    source: str
    checks: int
    expected_exit_code: int = 0
    narrowed_bytes: int = 0
    source_path: Path | None = None


class _CampaignRng:
    """A deterministic draw, so that a seed names one campaign on every machine and every
    interpreter: Knuth's MMIX multiplier and increment over 64 bits, the top bits taken."""

    def __init__(self, seed: int) -> None:
        self.state = (seed * 6364136223846793005 + 1442695040888963407) & MASK64

    def between(self, low: int, high: int) -> int:
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) & MASK64
        return low + (self.state >> 33) % (high - low + 1)


class _ExpectedValue:
    """The expected constant of each numbered check, one of them moved off by one when
    the program is the perturbed twin. The draws never depend on the perturbation, so a
    perturbed campaign differs from its seed's ordinary one in exactly one constant per
    program."""

    def __init__(self, perturbed_check: int) -> None:
        self.perturbed_check = perturbed_check

    def __call__(self, check_number: int, value: int) -> int:
        return value + (1 if check_number == self.perturbed_check else 0)


# The generated programs stay inside the selected scalar source profile
# (docs/implementation/contracts/compiler-source-values.md): no global object, whose
# authority the profile binds only through a composition; no pointer/integer cast; no
# pointer equality or ordering beyond comparison with null; no recursion; no switch.
# Every constant a check compares against is computed here, independently of the
# compiler and of the emulator.


def _memory(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """Pointers stored to a stack array of pointers, reloaded through an index the
    program computes, written through, and copied pointer by pointer."""
    element_count = rng.between(4, 7)
    stride, offset = rng.between(3, 19), rng.between(1, 50)
    rotation = rng.between(1, element_count - 1)
    slot_index = rng.between(0, element_count - 1)
    increment = rng.between(1, 9)
    cells = [i * stride + offset for i in range(element_count)]
    cell_index = (slot_index + rotation) % element_count
    updated_values = list(cells)
    updated_values[cell_index] += increment
    next_value = updated_values[((slot_index + 1) % element_count + rotation) % element_count]
    return f"""\
/* {name}: pointers stored to a stack array, reloaded through a computed index. */
int main(void)
{{
    long cells[{element_count}];
    long *slots[{element_count}];
    long *copies[{element_count}];
    long *p;
    long i, k, sum;
    for (i = 0; i < {element_count}; i++) {{
        cells[i] = i * {stride} + {offset};
        slots[i] = &cells[(i + {rotation}) % {element_count}];
    }}
    k = 0;
    for (i = 0; i < {element_count}; i++)
        if (cells[i] == {cells[slot_index]})
            k = i;
    p = slots[k];
    if (*p != {expected_value(1, cells[cell_index])})
        return 1;
    *p = *p + {increment};
    if (cells[{cell_index}] != {expected_value(2, updated_values[cell_index])})
        return 2;
    for (i = 0; i < {element_count}; i++)
        copies[i] = slots[i];
    if (*copies[(k + 1) % {element_count}] != {expected_value(3, next_value)})
        return 3;
    sum = 0;
    for (i = 0; i < {element_count}; i++)
        sum = sum + *copies[i];
    if (sum != {expected_value(4, sum(updated_values))})
        return 4;
    return 0;
}}
""", 4, 0


def _struct(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """Two pointers held in struct fields beside mixed-width scalars, the struct copied
    whole and reached through a pointer to the copy."""
    first_value, second_value = rng.between(2, 90), rng.between(1, 60)
    tag, small = rng.between(1, 40), rng.between(1, 300)
    value, multiplier, increment = rng.between(100, 900), rng.between(2, 9), rng.between(1, 9)
    reach_result = first_value * multiplier + second_value + value + small
    return f"""\
/* {name}: pointers in struct fields, the struct copied and reached through memory. */
struct rec {{
    int tag;
    long *first;
    short small;
    long value;
    long *second;
}};

static long reach(struct rec *q, long k)
{{
    return *q->first * k + *q->second + q->value + q->small;
}}

int main(void)
{{
    long a = {first_value};
    long b = {second_value};
    struct rec src;
    struct rec dst;
    src.tag = {tag};
    src.first = &a;
    src.small = {small};
    src.value = {value};
    src.second = &b;
    dst = src;
    if (reach(&dst, {multiplier}) != {expected_value(1, reach_result)})
        return 1;
    *dst.second = *dst.second + {increment};
    if (b != {expected_value(2, second_value + increment)})
        return 2;
    src.first = &b;
    if (*dst.first + *src.first != {expected_value(3, first_value + second_value + increment)})
        return 3;
    if (dst.tag + dst.small != {expected_value(4, tag + small)})
        return 4;
    return 0;
}}
""", 4, 0


def _call(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """A pointer crossing calls in both directions, and live across a nested call."""
    element_count = rng.between(5, 9)
    stride, offset = rng.between(2, 11), rng.between(0, 40)
    base_index = rng.between(1, element_count - 2)
    relative_index = rng.between(1, element_count - 1 - base_index)
    increment = rng.between(1, 9)
    arena = [i * stride + offset for i in range(element_count)]
    initial_value = arena[base_index]
    return f"""\
/* {name}: a pointer passed in, returned, and live across a nested call. */
static long *at(long *base, long index)
{{
    return base + index;
}}

static long bump(long *p, long by)
{{
    *p = *p + by;
    return *p;
}}

static long twice(long *p, long by)
{{
    long first = bump(p, by);
    return first + bump(p, by);
}}

int main(void)
{{
    long arena[{element_count}];
    long *q;
    long i;
    for (i = 0; i < {element_count}; i++)
        arena[i] = i * {stride} + {offset};
    q = at(arena, {base_index});
    if (*q != {expected_value(1, initial_value)})
        return 1;
    if (twice(q, {increment}) != {expected_value(2, 2 * initial_value + 3 * increment)})
        return 2;
    if (arena[{base_index}] != {expected_value(3, initial_value + 2 * increment)})
        return 3;
    if (*at(q, {relative_index}) != {expected_value(4, arena[base_index + relative_index])})
        return 4;
    return 0;
}}
""", 4, 0


def _stack(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """Pointer arguments past the eight argument registers, in the caller's outgoing
    area, beside one in a register."""
    argument_count = rng.between(10, 12)
    register_index = rng.between(0, 7)
    first_stack_index = rng.between(8, argument_count - 2)
    second_stack_index = rng.between(first_stack_index + 1, argument_count - 1)
    x, y = rng.between(1, 70), rng.between(1, 70)
    words = {i: rng.between(1, 99) for i in range(argument_count)
             if i not in (register_index, first_stack_index, second_stack_index)}
    first_word, last_word = min(words), max(words)
    subtracted_word = sorted(words)[1]
    params, args = [], []
    for i in range(argument_count):
        if i in (register_index, first_stack_index, second_stack_index):
            params.append(f"long *p{i}")
            args.append({register_index: "&x", first_stack_index: "&y", second_stack_index: "&z"}[i])
        else:
            params.append(f"long a{i}")
            args.append(str(words[i]))
    expected_sum = y + x + words[first_word] + words[last_word]
    return f"""\
/* {name}: pointer arguments beyond the argument registers. */
static long gather({", ".join(params)})
{{
    *p{second_stack_index} = *p{first_stack_index} + *p{register_index} + a{first_word} + a{last_word};
    return *p{second_stack_index} - a{subtracted_word};
}}

int main(void)
{{
    long x = {x};
    long y = {y};
    long z = 0;
    if (gather({", ".join(args)}) != {expected_value(1, expected_sum - words[subtracted_word])})
        return 1;
    if (z != {expected_value(2, expected_sum)})
        return 2;
    if (x + y != {expected_value(3, x + y)})
        return 3;
    return 0;
}}
""", 3, 0


def _nullable(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """A pointer or null chosen on a branch and returned, stored, tested against null
    and dereferenced where it is not null."""
    initial_value, increment = rng.between(1, 90), rng.between(1, 9)
    period = rng.between(2, 3)
    stride = rng.between(1, period - 1)
    offset = rng.between(0, period - 1)
    slot_count = rng.between(period + 1, 8)
    flags = [(i * stride + offset) % period for i in range(slot_count)]
    nonnull_count = sum(1 for flag in flags if flag)
    first_nonnull = next(i for i, flag in enumerate(flags) if flag)
    choose = ("""\
static long *choose(long *p, long flag)
{
    if (flag)
        return p;
    return 0;
}
""" if rng.between(0, 1) else """\
static long *choose(long *p, long flag)
{
    long *r = 0;
    if (flag)
        r = p;
    return r;
}
""")
    return f"""\
/* {name}: a pointer or null by branch, stored, and tested against null. */
{choose}
int main(void)
{{
    long x = {initial_value};
    long *hold[{slot_count}];
    long i, live, sum;
    for (i = 0; i < {slot_count}; i++)
        hold[i] = choose(&x, (i * {stride} + {offset}) % {period});
    live = 0;
    sum = 0;
    for (i = 0; i < {slot_count}; i++)
        if (hold[i] != 0) {{
            live = live + 1;
            sum = sum + *hold[i];
        }}
    if (live != {expected_value(1, nonnull_count)})
        return 1;
    if (sum != {expected_value(2, nonnull_count * initial_value)})
        return 2;
    x = x + {increment};
    if (*hold[{first_nonnull}] != {expected_value(3, initial_value + increment)})
        return 3;
    return 0;
}}
""", 3, 0


def _spill(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """More pointers live across calls than there are registers to keep them in."""
    pointer_count = rng.between(10, 14)
    stride, offset = rng.between(1, 13), rng.between(0, 30)
    rotation = rng.between(1, pointer_count - 1)
    first_index = rng.between(0, pointer_count - 1)
    second_index = (first_index + rng.between(1, pointer_count - 1)) % pointer_count
    first_increment, second_increment = rng.between(1, 50), rng.between(1, 50)
    values = [i * stride + offset for i in range(pointer_count)]
    targets = [(i + rotation) % pointer_count for i in range(pointer_count)]
    updated_values = list(values)
    first_target, second_target = targets[first_index], targets[second_index]
    updated_values[first_target] += first_increment
    first_result = updated_values[first_target]
    updated_values[second_target] += second_increment
    second_result = updated_values[second_target]
    target_sum = updated_values[first_target] + updated_values[second_target]
    names = [f"p{i}" for i in range(pointer_count)]
    pointers = ", ".join("*" + pointer for pointer in names)
    loads = " + ".join("*" + pointer for pointer in names)
    assignments = "".join(f"    {pointer} = &a[{targets[i]}];\n" for i, pointer in enumerate(names))
    return f"""\
/* {name}: pointers live across calls beyond the register file's reach. */
static long touch(long *p, long v)
{{
    *p = *p + v;
    return *p;
}}

int main(void)
{{
    long a[{pointer_count}];
    long {pointers};
    long i, s;
    for (i = 0; i < {pointer_count}; i++)
        a[i] = i * {stride} + {offset};
{assignments}    s = touch(p{first_index}, {first_increment});
    s = s + touch(p{second_index}, {second_increment});
    s = s + {loads};
    if (s != {expected_value(1, first_result + second_result + sum(updated_values))})
        return 1;
    if (a[{first_target}] + a[{second_target}] != {expected_value(2, target_sum)})
        return 2;
    return 0;
}}
""", 2, 0


def _narrow(name: str, rng: _CampaignRng, expected_value: _ExpectedValue) -> tuple[str, int, int]:
    """A local array narrowed to exactly its own bytes by the plan-bound `csetbounds`
    primitive, written through the narrowed capability and read back through both.

    The length is a multiple of 256 bytes, the stack region's granule under the plan's
    representability decision, and the array is the frame's only object, so it sits at
    the top of the harness stack where the independent plan request places it."""
    element_count = 32 * rng.between(1, 3)
    stride, offset = rng.between(1, 17), rng.between(0, 60)
    read_index, write_index = rng.between(0, element_count - 1), rng.between(0, element_count - 1)
    increment = rng.between(1, 9)
    values = [i * stride + offset for i in range(element_count)]
    updated_values = list(values)
    updated_values[write_index] += increment
    return f"""\
/* {name}: a local array narrowed to its own bytes by a plan-bound csetbounds. */
extern long *csetbounds(long *, unsigned long);

int main(void)
{{
    long values[{element_count}];
    long *p = csetbounds(values, {8 * element_count}UL);
    long i, sum;
    for (i = 0; i < {element_count}; i++)
        p[i] = i * {stride} + {offset};
    if (p[{read_index}] != {expected_value(1, values[read_index])})
        return 1;
    p[{write_index}] = p[{write_index}] + {increment};
    sum = 0;
    for (i = 0; i < {element_count}; i++)
        sum = sum + values[i];
    if (sum != {expected_value(2, sum(updated_values))})
        return 2;
    if (values[{write_index}] != {expected_value(3, updated_values[write_index])})
        return 3;
    return 0;
}}
""", 3, 8 * element_count


PATTERNS: Final = (_memory, _struct, _call, _stack, _nullable, _spill, _narrow)

# Each pattern's check count, fixed so that a perturbed twin can name its check before
# the pattern draws anything.
CHECKS: Final[dict[str, int]] = {"memory": 4, "struct": 4, "call": 4, "stack": 3,
                                 "nullable": 3, "spill": 2, "narrow": 3}


def pattern_names() -> list[str]:
    return [generate.__name__.lstrip("_") for generate in PATTERNS]


def programs(seed: int, count: int, perturb: bool = False,
             patterns: list[str] | None = None) -> list[Program]:
    """`count` programs cycling over the patterns, every constant drawn from `seed`.

    Deterministic by construction: the same seed, count and pattern selection name the
    same texts, so a campaign a completion note quotes can be regenerated and a digest
    held against it. `patterns` selects a subset in the table's order, every pattern by
    default. With `perturb`, program `program_index` moves check
    `program_index // len(selected) % checks + 1` off by one. The program should return
    the check number. Both variants use the same random draws.
    """
    unknown = sorted(set(patterns or []) - set(pattern_names()))
    if unknown:
        raise ValueError(f"no generator pattern named {', '.join(unknown)}")
    selected = [generate for generate in PATTERNS
                if patterns is None or generate.__name__.lstrip("_") in patterns]
    rng = _CampaignRng(seed)
    generated: list[Program] = []
    for program_index in range(count):
        generate = selected[program_index % len(selected)]
        pattern = generate.__name__.lstrip("_")
        perturbed_check = program_index // len(selected) % CHECKS[pattern] + 1 if perturb else 0
        name = f"g{seed}-{program_index:02d}-{pattern}" + (f"-p{perturbed_check}" if perturbed_check else "")
        source, checks, narrowed_bytes = generate(name, rng, _ExpectedValue(perturbed_check))
        if checks != CHECKS[pattern]:
            raise AssertionError(f"{pattern} carries {checks} checks, not {CHECKS[pattern]}")
        generated.append(Program(name, pattern, source, checks, perturbed_check, narrowed_bytes))
    return generated


# =====================================================================================
# The program-level loop over one input
# =====================================================================================


# What a narrowing compilation reads beside its source, and the prefix and suffixes of the
# sidecars the compiler writes there: the exported plan, the sealed operation roster and
# the emitted sites a final-byte census joins. The compiler creates each sidecar
# exclusively, so a stale one in a reused --keep directory is removed before it runs.
NARROWING_INPUTS: Final[tuple[str, ...]] = ("plan.json", "profile.json", "composition.json")
NARROWING_OUTPUT: Final = "narrowing"
NARROWING_SIDECARS: Final[tuple[str, ...]] = (".plan.json", ".operations.json", ".sites.json")


def narrowing_files(fresh: Path) -> tuple[tuple[str, str | None], ...]:
    """The digest of every file a narrowing compilation reads or writes beside its source,
    `None` for one that is absent, so a later census can join a recorded run by digest."""
    names = (*NARROWING_INPUTS, *(f"{NARROWING_OUTPUT}{suffix}" for suffix in NARROWING_SIDECARS))
    return tuple((name, _sha256((fresh / name).read_bytes()) if (fresh / name).is_file()
                  else None) for name in names)


@functools.cache
def harness_stack() -> tuple[int, int]:
    """The program harness's stack, `[base, top)`, as the assembler lays it out."""
    _, symbols, _ = asm.Assembler(compose("main:\n        ret\n"), "layout").assemble()
    return symbols["__vos_stack"][1], symbols["__vos_stack_top"][1]


def narrowing_inputs(fresh: Path, source: bytes, profile: Path, length: int) -> list[str]:
    """Write the independent plan inputs one narrowing program compiles against, and
    return the compiler arguments that name them.

    The composition places the harness stack and the one requested local at its top;
    the plan's single region is that stack and its single request that local, bound to
    `main`'s first narrowing. The context binds the exact source bytes the compiler
    reads, the executed profile and the composition, so a changed input is refused.
    Sidecars an earlier run left here are removed first.
    """
    fresh.mkdir(parents=True, exist_ok=True)
    for suffix in NARROWING_SIDECARS:
        (fresh / f"{NARROWING_OUTPUT}{suffix}").unlink(missing_ok=True)
    (fresh / "profile.json").write_bytes(profile.read_bytes())
    base, top = harness_stack()
    composition = {"target_hart": 0, "stack_base": base, "stack_size": top - base,
                   "initial_csp": top, "requested_local_base": top - length,
                   "requested_local_size": length}
    (fresh / "composition.json").write_text(json.dumps(composition), encoding="utf-8")
    plan = {
        "schema": "verifiedos-typed-narrowing-input-v1",
        "context": {"source_sha256": _sha256(source),
                    "profile_sha256": _sha256(profile.read_bytes()),
                    "composition_sha256": _sha256((fresh / "composition.json").read_bytes())},
        "regions": [{"region_id": 1, "authority_id": 1, "base": base, "size": top - base}],
        "requests": [{"request_id": 1, "parent_base": base, "parent_size": top - base,
                      "offset": top - length - base, "stride": 0, "last": 0,
                      "length": length}],
        "bindings": [{"function_name": "main", "operation_ordinal": 0, "function_id": 1,
                      "operation_id": 1, "region_id": 1, "authority_id": 1,
                      "request_id": 1}],
    }
    (fresh / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    return ["-fverifiedos-narrowing-plan", "plan.json", "-fverifiedos-profile", "profile.json",
            "-fverifiedos-composition", "composition.json",
            "-fverifiedos-narrowing-output", NARROWING_OUTPUT]


@dataclass(frozen=True)
class InterpreterResult:
    """One `ccomp -interp` run: CompCert's reference interpreter for the source, which is
    the program-level loop's source-side reading of what `main` returns."""

    argv: tuple[str, ...]
    exit_code: int
    code: int | None
    diagnostics: str


_TERMINATED_RE = re.compile(
    r"^Time \d+: program terminated \(exit code = (-?\d+)\)\s*$", re.MULTILINE)


def interpret_c(ccomp: list[str], source: Path, fresh: Path,
                timeout: int = COMPILE_TIMEOUT, *, expected_sha256: str = "") -> InterpreterResult:
    """Run the same compiler's `-interp` over one source in `fresh`.

    The reading is the exit code the interpreter reports for `main`, and only where it
    reports exactly one termination; a stuck state, an undefined behaviour the
    interpreter detects, a timeout or a second termination line leave it `None`.
    """
    fresh = fresh.resolve()
    prepared = preprocess_c(ccomp, source, fresh, timeout)
    argv = [*ccomp, "-interp", prepared.path.name]
    if not prepared.sha256 or (expected_sha256 and prepared.sha256 != expected_sha256):
        return InterpreterResult(tuple(argv), -1, None,
                           prepared.diagnostics if not prepared.sha256 else "preprocessed input changed")
    try:
        done = subprocess.run(argv, cwd=fresh, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return InterpreterResult(tuple(argv), -1, None, f"no exit within {timeout}s")
    except OSError as err:
        return InterpreterResult(tuple(argv), -1, None, f"could not run: {err}")
    diagnostics = done.stdout + done.stderr
    if (not prepared.path.is_file()
            or _sha256(prepared.path.read_bytes()) != prepared.sha256):
        return InterpreterResult(tuple(argv), -1, None, "preprocessed input changed during interpretation")
    ended = _TERMINATED_RE.findall(done.stdout)
    code = int(ended[0]) if len(ended) == 1 else None
    return InterpreterResult(tuple(argv), done.returncode, code, diagnostics.strip()[-600:])


@dataclass(frozen=True)
class Report:
    """One program through the loop, as far as it got."""

    name: str
    pattern: str
    source_sha256: str
    checks: int
    compiled: CompilationResult | None
    refusals: tuple[Refusal, ...]
    image_bytes: int
    emulator_run: EmulatorRun | None
    verdict: str
    detail: str
    expected_exit_code: int = 0
    interpreted: InterpreterResult | None = None
    narrowed_bytes: int = 0
    narrowing_files: tuple[tuple[str, str | None], ...] = ()


def target_code(emulator_run: EmulatorRun | None) -> int | None:
    """What the image says `main` returned: 0 on success, the code below `TRAP_BASE`
    on a failed check, and nothing for a trap or a run with no verdict."""
    if emulator_run is None:
        return None
    if emulator_run.verdict == "pass":
        return 0
    if emulator_run.verdict == "fail" and emulator_run.code is not None and emulator_run.code < TRAP_BASE:
        return emulator_run.code
    return None


def as_expected(report: Report) -> bool:
    """Whether the program ended where its source says it ends: every check held for an
    ordinary program, and the one moved check failed for a perturbed twin."""
    if report.expected_exit_code == 0:
        return report.verdict == "pass"
    return report.verdict == "fail" and target_code(report.emulator_run) == report.expected_exit_code


def run_program(program: Program, ccomp: list[str], workdir: Path,
                simulator: list[str] | None, profile: Path, waits: str, *,
                compile_timeout: int = COMPILE_TIMEOUT, run_timeout: int = RUN_TIMEOUT,
                inst_limit: int = INST_LIMIT, interp: bool = False) -> Report:
    """Compile, scan, assemble, and run one program, stopping at the first thing that
    does not go through and saying which it was.

    With `interp`, the same compiler's reference interpreter also runs the source, and
    an image whose `main` returned something other than what the interpreter reports is
    `source-disagrees` rather than a pass or a failure.
    """
    # A narrowing program is handed over as `.i`, so the bytes the plan binds are the
    # bytes the compiler reads rather than a preprocessor's rewriting of them.
    source = program.source_path or workdir / f"{program.name}{'.i' if program.narrowed_bytes else '.c'}"
    if program.source_path is None:
        source.write_text(program.source, encoding="utf-8", newline="\n")
    # The primitive has target semantics and no C interpreter meaning, so a narrowing
    # program has no source-side reading.
    extra = (narrowing_inputs(workdir / program.name, source.read_bytes(), profile,
                              program.narrowed_bytes) if program.narrowed_bytes else [])
    compiled = compile_c([*ccomp, *extra], source, workdir / program.name, compile_timeout)
    digest = compiled.preprocessed.source_sha256
    interpreted = (interpret_c(ccomp, compiled.preprocessed.path,
                               workdir / f"{program.name}.interp", compile_timeout,
                               expected_sha256=compiled.preprocessed.sha256)
                   if interp and not program.narrowed_bytes and compiled.stream is not None else None)
    bound = narrowing_files(workdir / program.name) if program.narrowed_bytes else ()

    def report(compiled: CompilationResult | None, found: tuple[Refusal, ...], size: int,
               emulator_run: EmulatorRun | None, verdict: str, detail: str) -> Report:
        return Report(program.name, program.pattern, digest, program.checks, compiled,
                      found, size, emulator_run, verdict, detail, program.expected_exit_code, interpreted,
                      program.narrowed_bytes, bound)

    if compiled.stream is None:
        return report(compiled, (), 0, None, "ccomp-refused",
                      f"ccomp exited {compiled.exit_code}: {compiled.diagnostics}")
    elf = workdir / f"{program.name}.elf"
    found, size = assemble(compiled.stream, program.name, elf)
    if found:
        mnemonics = sum(1 for r in found if r.kind == "mnemonic")
        return report(compiled, tuple(found), 0, None, "dialect-refused",
                      f"{len(found)} refusal(s) the dialect does not assemble, "
                      f"{mnemonics} of them mnemonics")
    if simulator is None:
        return report(compiled, (), size, None, "assembled",
                      f"{size} bytes of image; {waits}")
    emulator_run = run_image(simulator, profile, elf, workdir, run_timeout, inst_limit)
    target = target_code(emulator_run)
    if interpreted is not None and target is not None and interpreted.code != target:
        return report(compiled, (), size, emulator_run, "source-disagrees",
                      f"the image's main returned {target}; the interpreter reports "
                      f"{interpreted.code}")
    return report(compiled, (), size, emulator_run, emulator_run.verdict, emulator_run.detail)


def refusal_json(refusal: Refusal) -> Json:
    return {"kind": refusal.kind, "name": refusal.name, "line": refusal.line,
            "detail": refusal.detail}


def compiled_json(compiled: CompilationResult) -> Json:
    prepared = compiled.preprocessed
    return {"argv": list(compiled.argv), "exit": compiled.exit_code, "said": compiled.diagnostics,
            "stream_sha256": compiled.stream_sha256, "lines": compiled.lines,
            "preprocessed_sha256": prepared.sha256 or None,
            "preprocess": {"argv": list(prepared.argv), "cwd": prepared.cwd,
                           "exit": prepared.exit_code, "said": prepared.diagnostics,
                           "source_sha256": prepared.source_sha256 or None}}


def _emulator_run_json(emulator_run: EmulatorRun) -> Json:
    return {"verdict": emulator_run.verdict, "code": emulator_run.code, "records": emulator_run.record_count,
            "digest": emulator_run.trace_digest, "capability_roundtrip": emulator_run.cap_roundtrip,
            "output_sha256": _sha256(emulator_run.emitted), "output_length": len(emulator_run.emitted),
            "detail": emulator_run.detail}


def report_json(report: Report) -> Json:
    files = dict[str, Json](report.narrowing_files)
    return {
        "name": report.name, "pattern": report.pattern,
        "source_sha256": report.source_sha256, "checks": report.checks,
        "verdict": report.verdict, "detail": report.detail,
        "ccomp": None if report.compiled is None else compiled_json(report.compiled),
        "refusals": [refusal_json(r) for r in report.refusals],
        "image_bytes": report.image_bytes,
        "run": None if report.emulator_run is None else _emulator_run_json(report.emulator_run),
        "expect": report.expected_exit_code, "narrowing": report.narrowed_bytes,
        "narrowing_files": files if report.narrowed_bytes else None,
        "interp": None if report.interpreted is None else {
            "argv": list(report.interpreted.argv), "exit": report.interpreted.exit_code,
            "code": report.interpreted.code},
    }


def grouped(found: tuple[Refusal, ...] | list[Refusal]) -> list[tuple[str, str, list[int]]]:
    """The refusals as one row per name: kind, name, and the lines it occurs on."""
    rows: dict[tuple[str, str], list[int]] = {}
    for refusal in found:
        rows.setdefault((refusal.kind, refusal.name), []).append(refusal.line)
    order = {"mnemonic": 0, "relocation": 1, "label": 2, "directive": 3, "section": 4,
             "operand": 5, "symbol": 6, "layout": 7}
    return [(kind, name, lines) for (kind, name), lines
            in sorted(rows.items(), key=lambda item: (order.get(item[0][0], 9), item[0][1]))]


def disagreements(current: list[Report], against: dict[str, Json]) -> list[str]:
    """Where this run's answers to the two questions differ from a recorded run's.

    The program names, top-source and preprocessed-unit digests must match before the
    HTIF code and trace digest are compared. Legacy unbound records, duplicate names
    and missing campaign members are findings.
    The recorded run is a `--json` report of this command.
    """
    recorded = against.get("programs")
    if not isinstance(recorded, list):
        return ["the recorded run carries no `programs` list"]
    by_name: dict[str, dict[str, Json]] = {}
    for entry in recorded:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            return ["the recorded run carries an invalid program entry"]
        name = cast("str", entry["name"])
        if name in by_name:
            return [f"{name}: duplicate name in the recorded run"]
        by_name[name] = entry
    out: list[str] = []
    names = {report.name for report in current}
    if len(names) != len(current):
        return ["the current run carries duplicate program names"]
    out += [f"{name}: not in the current run" for name in by_name if name not in names]
    for report in current:
        recorded_report = by_name.get(report.name)
        if recorded_report is None:
            out.append(f"{report.name}: not in the recorded run")
            continue
        if report.source_sha256 != recorded_report.get("source_sha256"):
            out.append(f"{report.name}: source digest differs from the recorded run")
            continue
        prior_compiler = recorded_report.get("ccomp")
        recorded_unit_digest = (prior_compiler.get("preprocessed_sha256")
                      if isinstance(prior_compiler, dict) else None)
        current_unit_digest = report.compiled.preprocessed.sha256 if report.compiled else ""
        if (not current_unit_digest or not isinstance(recorded_unit_digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", recorded_unit_digest) is None):
            out.append(f"{report.name}: missing preprocessed input identity")
            continue
        if current_unit_digest != recorded_unit_digest:
            out.append(f"{report.name}: preprocessed input digest differs from the recorded run")
            continue
        recorded_run = recorded_report.get("run")
        if report.emulator_run is None or not isinstance(recorded_run, dict):
            # one side or both stopped short of the emulator, so the verdicts are what
            # there is to compare: a stream refused here and assembled there is a finding
            if report.verdict != recorded_report.get("verdict"):
                out.append(f"{report.name}: verdict {report.verdict!r} against the "
                           f"recorded {recorded_report.get('verdict')!r}")
            elif report.emulator_run is not None or recorded_run is not None:
                out.append(f"{report.name}: only one run carries emulator evidence")
            continue
        if report.emulator_run.code != recorded_run.get("code"):
            out.append(f"{report.name}: HTIF {report.emulator_run.code} against the recorded "
                       f"{recorded_run.get('code')}")
        elif report.emulator_run.trace_digest != recorded_run.get("digest"):
            out.append(f"{report.name}: trace digest {report.emulator_run.trace_digest} over "
                       f"{report.emulator_run.record_count} records against the recorded "
                       f"{recorded_run.get('digest')} over {recorded_run.get('records')}")
    return out


# =====================================================================================
# The component level: the declared output encoding and its comparator
# =====================================================================================


@dataclass(frozen=True)
class Output:
    """One side's result under the declared encoding.

    `verdict` is the side's exit verdict: the Wasm host's process status, which
    `run_demo.mjs` makes 0 for `true` and 1 otherwise, or the purecap image's HTIF exit
    code, `None` where the emulator gave none. The bytes are the runner's standard output
    on the host side and the emulator's terminal log on the purecap side, carried as
    their SHA-256 and length with a short head for a reader; `produced_by` says how.
    """

    side: str
    verdict: int | None
    output_sha256: str
    output_length: int
    output_head: str
    produced_by: str

    def to_json(self) -> dict[str, Json]:
        return {"encoding": ENCODING, "side": self.side, "verdict": self.verdict,
                "output_sha256": self.output_sha256, "output_length": self.output_length,
                "output_head": self.output_head, "produced_by": self.produced_by}


def output_of(side: str, verdict: int | None, emitted: bytes, produced_by: str) -> Output:
    head = emitted[:64].decode("utf-8", errors="replace")
    return Output(side, verdict, _sha256(emitted), len(emitted), head, produced_by)


def read_output(path: Path, expected_side: str | None = None) -> Output:
    """A record written by `to_json`, refused by name where it is not one."""
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"{path}: not a record object")
    record = cast("dict[str, object]", raw)
    if record.get("encoding") != ENCODING:
        raise ValueError(f"{path}: encoding {record.get('encoding')!r} is not {ENCODING}")
    side, digest = record.get("side"), record.get("output_sha256")
    length, head = record.get("output_length"), record.get("output_head")
    verdict, produced = record.get("verdict"), record.get("produced_by")
    if not (isinstance(side, str) and isinstance(digest, str) and type(length) is int
            and isinstance(head, str) and isinstance(produced, str)
            and (verdict is None or type(verdict) is int)):
        raise ValueError(f"{path}: a field of the record is missing or of the wrong type")
    if side not in ("wasm-host", "purecap") or (bool(expected_side) and side != expected_side):
        raise ValueError(f"{path}: side {side!r} is not {expected_side or 'a component side'}")
    if length < 0 or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError(f"{path}: invalid output length or SHA-256 digest")
    return Output(side, verdict, digest, length, head, produced)


@dataclass(frozen=True)
class Disagreement:
    """The first field on which the two sides differ, and both readings of it."""

    field: str
    host: str
    purecap: str

    def line(self) -> str:
        return f"{self.field}: host {self.host}, purecap {self.purecap}"


def compare_outputs(host: Output, purecap: Output, host_bytes: bytes | None = None,
                    purecap_bytes: bytes | None = None) -> Disagreement | None:
    """The first disagreement between the two sides, or `None` where they agree.

    The verdict is compared first, because a component whose verdicts differ has already
    decided the question; then the length, then the digest, and where both sides' bytes
    are in hand the first differing byte is named rather than the digests.
    """
    if host.side != "wasm-host" or purecap.side != "purecap":
        return Disagreement("side", host.side, purecap.side)
    if host.verdict is None or purecap.verdict is None:
        return Disagreement("verdict", str(host.verdict), str(purecap.verdict))
    if host.verdict != purecap.verdict:
        return Disagreement("verdict", str(host.verdict), str(purecap.verdict))
    if host.output_length != purecap.output_length:
        return Disagreement("output_length", str(host.output_length),
                            str(purecap.output_length))
    if host.output_sha256 == purecap.output_sha256:
        return None
    if host_bytes is not None and purecap_bytes is not None:
        for offset, (a, b) in enumerate(zip(host_bytes, purecap_bytes, strict=False)):
            if a != b:
                return Disagreement(f"output byte {offset}", f"{a:#04x}", f"{b:#04x}")
    return Disagreement("output_sha256", host.output_sha256, purecap.output_sha256)


def wasm_output(module: Path, runner: list[str], cwd: Path,
                timeout: int = RUN_TIMEOUT) -> tuple[Output, bytes]:
    """Run one compiled module on the Wasm oracle's host and read its side."""
    argv = [*runner, str(module)]
    produced = " ".join(argv)
    try:
        done = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout,
                              check=False)
    except subprocess.TimeoutExpired:
        return output_of("wasm-host", None, b"", f"{produced} (no exit within {timeout}s)"), b""
    except OSError as err:
        return output_of("wasm-host", None, b"", f"{produced} (could not run: {err})"), b""
    return output_of("wasm-host", done.returncode, done.stdout, produced), done.stdout


def purecap_output(elf: Path, simulator: list[str], profile: Path, workdir: Path,
                   timeout: int = RUN_TIMEOUT,
                   inst_limit: int = INST_LIMIT) -> tuple[Output, bytes]:
    """Run one lowered image on the golden emulator and read its side."""
    emulator_run = run_image(simulator, profile, elf, workdir, timeout, inst_limit)
    produced = (f"{' '.join(simulator)} --config {profile} --trace-commit "
                f"--terminal-log <log> {elf.name}: {emulator_run.detail}")
    return output_of("purecap", emulator_run.code, emulator_run.emitted, produced), emulator_run.emitted


@dataclass(frozen=True)
class LoweringResult:
    """A component's C through the backend and the assembler, stage by stage."""

    compiled: CompilationResult
    refusals: tuple[Refusal, ...]
    elf_sha256: str | None


def lower_component(source: Path, ccomp: list[str], workdir: Path,
                    timeout: int = COMPILE_TIMEOUT) -> tuple[LoweringResult, Path | None]:
    """Compile one component with `ccomp -S` in a fresh directory and assemble it under
    the component harness; the image is returned only where every stage went through."""
    compiled = compile_c(ccomp, source, workdir / source.stem, timeout)
    if compiled.stream is None:
        return LoweringResult(compiled, (), None), None
    elf = workdir / f"{source.stem}.elf"
    elf.unlink(missing_ok=True)
    found, _ = assemble(compiled.stream, source.stem, elf, COMPONENT_PROLOGUE)
    if found:
        return LoweringResult(compiled, tuple(found), None), None
    return LoweringResult(compiled, (), _sha256(elf.read_bytes())), elf
