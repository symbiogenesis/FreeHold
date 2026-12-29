# SPDX-License-Identifier: Apache-2.0
"""Prepare the [standalone copy source recipe](../../docs/implementation/contracts/fixed-packages.md#standalone-copy-service-source-recipe)."""

import json
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Final

from cheriasm.pin import verify as verify_cheriasm
from vos import (
    asm,
    compiler_diff,
    compiler_provenance,
    copy_envelope,
    copy_notification,
    copy_service,
    copy_target,
    dialect,
)
from vos.atomic import atomic_path
from vos.boot_target import compiler_inputs
from vos.copy_package_sources import ADAPTERS, C_FILES, DATA_INPUTS, source_paths
from vos.jsonutil import unique_object
from vos.receipts import digest, digest_bytes

FORMAT: Final = "verifiedos-copy-package-sources-1"
RECORD: Final = "source-record.json"
TARGET_RECORD: Final = "target-record.json"
TARGET_STREAM: Final = "package.s"
UNIT: Final = "src/package_unit.c"
LIMITS: Final = (
    "Source preparation only: no target emission, installed activation or wiring, "
    "fixed artifact, correspondence, TAL/CIC or production-admission verdict."
)
_INCLUDE: Final = re.compile(r'^\s*#\s*include\s*(?:<([^>"\r\n]+)>|"([^>"\r\n]+)")\s*$')
_COMMENTS: Final = re.compile(r'''(?P<literal>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|/\*.*?\*/|//[^\r\n]*''', re.DOTALL)


class PackageError(ValueError):
    """The standalone source preparation cannot be reproduced safely."""


def _capture(root: Path) -> dict[str, bytes]:
    initial = {name: (root / "components/copy-service" / name).read_bytes() for name in C_FILES}
    _includes({**initial, "include/copy_service_config.h": b""})
    captured: dict[str, bytes] = {}
    for relative in source_paths(root):
        path = root / relative
        if path.resolve() != path or not path.is_file():
            raise PackageError(f"source must be an unredirected regular file: {relative}")
        captured[relative] = path.read_bytes()
    verify_cheriasm(root / "tools")
    if set(source_paths(root)) != set(captured):
        raise PackageError("copy package helper closure changed during capture")
    return captured


def _stable(root: Path, captured: dict[str, bytes], *, verify_closure: bool = False) -> None:
    if verify_closure and set(source_paths(root)) != set(captured):
        raise PackageError("copy package helper closure changed during preparation")
    for relative, raw in captured.items():
        path = root / relative
        if path.resolve() != path or not path.is_file() or path.read_bytes() != raw:
            raise PackageError(f"copy package source changed during preparation: {relative}")


def _includes(outputs: dict[str, bytes]) -> None:
    """Reject undeclared or dynamic includes in the complete prepared C population."""
    for relative, raw in outputs.items():
        if not relative.endswith((".c", ".h")):
            continue
        text = raw.decode("utf-8")
        if "\0" in text:
            raise PackageError(f"embedded NUL in C source: {relative}")
        text = text.removeprefix("\ufeff")
        if "\ufeff" in text:
            raise PackageError(f"embedded BOM in C source: {relative}")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if re.search(r"\?\?[=/'()!<>-]", text) or "%:" in text:
            raise PackageError(f"unsupported C preprocessing spelling in {relative}")
        if re.search(r"\\[ \t\v\f]+\n", text):
            raise PackageError(f"unsupported whitespace after escaped C newline in {relative}")
        text = text.replace("\\\n", "")
        if re.search(r"\?\?[=/'()!<>-]", text) or "%:" in text:
            raise PackageError(f"unsupported C preprocessing spelling in {relative}")
        text = _COMMENTS.sub(lambda match: match[0] if match["literal"] is not None else
                             "".join(char if char in "\r\n" else " " for char in match[0]), text)
        for line in text.splitlines():
            directive = re.match(r"^\s*#\s*(\w+)", line)
            if directive is None:
                continue
            if directive[1] not in {"include", "define", "if", "ifdef", "ifndef", "elif", "else", "endif", "error"}:
                raise PackageError(f"unsupported C directive in {relative}: {line.strip()}")
            if directive[1] != "include":
                continue
            match = _INCLUDE.fullmatch(line)
            if match is None:
                raise PackageError(f"unsupported C include in {relative}: {line.strip()}")
            standard, local = match.groups()
            if standard is not None:
                name = standard
                if name not in {"stddef.h", "stdint.h", "stdatomic.h"}:
                    raise PackageError(f"unbound standard header in {relative}: {name}")
                continue
            name = local
            if Path(name).is_absolute() or "\\" in name or ".." in Path(name).parts:
                raise PackageError(f"escaping local C include in {relative}: {name}")
            candidates = (str(Path(relative).parent / name).replace("\\", "/"), f"include/{name}")
            if not any(candidate in outputs for candidate in candidates):
                raise PackageError(f"unbound local C include in {relative}: {name}")


def _outputs(captured: dict[str, bytes], staging: Path) -> dict[str, bytes]:
    for relative in DATA_INPUTS:
        path = staging / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(captured[relative])
    for relative in ADAPTERS:
        path = staging / "components/copy-service" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(captured[f"components/copy-service/{relative}"])
    outputs = {name: captured[f"components/copy-service/{name}"] for name in C_FILES}
    config = copy_service.configuration(staging)
    outputs["include/copy_service_config.h"] = copy_service.configuration_header(config).encode("utf-8")
    outputs[ADAPTERS[0]] = copy_target.adapter(staging).encode("utf-8")
    outputs[ADAPTERS[1]] = copy_notification.adapter(staging).encode("utf-8")
    _includes(outputs)
    return outputs


def _record(captured: dict[str, bytes], outputs: dict[str, bytes]) -> dict[str, object]:
    return {
        "format": FORMAT, "member": "copy-service",
        "sources": {name: digest_bytes(raw) for name, raw in captured.items()},
        "outputs": {name: digest_bytes(raw) for name, raw in sorted(outputs.items())},
        "recipe": {"translation_unit": UNIT, "include_directories": ["include"],
                   "compiler_arguments": ["-S", "-fverifiedos-typed"], "assembly_adapters": list(ADAPTERS),
                   "dead_elimination": False, "comparison_wrapper": False},
        "native_output": None, "producer_qualification": None, "installed_entry_set": None,
        "production_admission": False, "limits": LIMITS,
    }


def _encoded(record: dict[str, object]) -> bytes:
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _destinations(output: Path, names: set[str], inputs: list[Path]) -> dict[str, Path]:
    if output.resolve() != output or any(path.is_relative_to(output) for path in inputs):
        raise PackageError("copy package output redirects or contains consumed inputs")
    if output.exists() and not output.is_dir():
        raise PackageError("copy package output must be a directory")
    if output.exists():
        for path in output.rglob("*"):
            if path.is_symlink() or path.is_junction() or (path.is_file() and path.relative_to(output).as_posix() not in names):
                raise PackageError(f"unexpected prepared output: {path}")
    identities: set[tuple[int, int]] = set()
    for source in inputs:
        metadata = source.stat()
        identities.add((metadata.st_dev, metadata.st_ino))
    selected: dict[str, Path] = {}
    for name in sorted(names):
        path = output / name
        if path.resolve() != path or path.is_dir():
            raise PackageError(f"prepared output redirects or is a directory: {name}")
        if path.exists():
            metadata = path.stat()
            identity = (metadata.st_dev, metadata.st_ino)
            if identity in identities:
                raise PackageError(f"prepared output aliases an input or peer: {name}")
            identities.add(identity)
        selected[name] = path
    return selected


def _render(root: Path, output: Path, captured: dict[str, bytes]) -> dict[str, bytes]:
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".copy-package-", dir=output.parent) as temporary:
        outputs = _outputs(captured, Path(temporary))
    _stable(root, captured)
    return outputs


def prepare(root: Path, output: Path) -> dict[str, object]:
    """Publish a replayable source snapshot, without invoking a target producer."""
    root, output = root.resolve(), output.absolute()
    captured = _capture(root)
    names = {*C_FILES, *ADAPTERS, "include/copy_service_config.h", RECORD}
    paths = _destinations(output, names, [root / name for name in captured])
    outputs = _render(root, output, captured)
    record = _record(captured, outputs)
    _destinations(output, names, [root / name for name in captured])
    _stable(root, captured, verify_closure=True)
    for name, raw in outputs.items():
        path = paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        with atomic_path(path) as pending:
            pending.write_bytes(raw)
    _stable(root, captured)
    for name, raw in outputs.items():
        if paths[name].read_bytes() != raw:
            raise PackageError(f"prepared output changed before record publication: {name}")
    with atomic_path(paths[RECORD]) as pending:
        pending.write_bytes(_encoded(record))
    return record


def _checked_sources_detail(
    root: Path, output: Path,
) -> tuple[dict[str, bytes], dict[str, Path], dict[str, object], dict[str, bytes]]:
    root, output = root.resolve(), output.absolute()
    captured = _capture(root)
    names = {*C_FILES, *ADAPTERS, "include/copy_service_config.h", RECORD}
    paths = _destinations(output, names, [root / name for name in captured])
    raw = paths[RECORD].read_bytes()
    record = json.loads(raw, object_pairs_hook=unique_object)
    outputs = _render(root, output, captured)
    expected = _record(captured, outputs)
    if record != expected or raw != _encoded(expected):
        raise PackageError("prepared copy package record differs from the current source recipe")
    for name, blob in outputs.items():
        if not paths[name].is_file() or digest(paths[name]) != digest_bytes(blob):
            raise PackageError(f"prepared copy package output differs: {name}")
    _stable(root, captured, verify_closure=True)
    if paths[RECORD].read_bytes() != raw:
        raise PackageError("prepared copy package record changed during checking")
    return captured, paths, expected, outputs


def _checked_sources(root: Path, output: Path) -> tuple[dict[str, object], dict[str, bytes]]:
    _, _, expected, outputs = _checked_sources_detail(root, output)
    return expected, outputs


def check(root: Path, output: Path) -> dict[str, object]:
    """Recompute the recipe and refuse any changed input, record or output population."""
    record, _ = _checked_sources(root, output)
    return record


def _target_inputs(compiler: Path) -> tuple[list[str], dict[str, str]]:
    configuration = compiler.with_name("compcert.ini")
    runtime = compiler.parent / "runtime"
    arguments = ["-conf", str(configuration), "-stdlib", str(runtime)]
    identities = compiler_inputs(["-conf", str(configuration), "-stdlib", str(runtime / "include")])
    commands = [line.removeprefix("prepro=") for line in configuration.read_text(encoding="utf-8").splitlines()
                if line.startswith("prepro=")]
    if len(commands) != 1 or not (prepro := shlex.split(commands[0])) or not Path(prepro[0]).is_absolute():
        raise PackageError("contained compiler configuration must name one absolute preprocessor executable")
    executable = Path(prepro[0]).resolve(strict=True)
    identities[str(executable)] = digest(executable)
    return arguments, identities


def _check_preprocessed_headers(unit: Path, source: Path, allowed: set[Path]) -> None:
    for include in re.findall(r'^# \d+ "([^"\n]+)"', unit.read_text(encoding="utf-8"), re.MULTILINE):
        if include in {"<built-in>", "<command line>"}:
            continue
        if (source.parent / include).resolve() not in allowed:
            raise PackageError(f"standalone copy package used an unbound preprocessing input: {include}")


def lower(root: Path, prepared: Path, output: Path, compiler: Path) -> dict[str, object]:
    """Lower the complete prepared unit and adapters without selecting an installed layout."""
    return _lower(root, prepared, output, compiler, lock=root.resolve() / compiler_provenance.LOCK)


def _lower(root: Path, prepared: Path, output: Path, compiler: Path, *, lock: Path) -> dict[str, object]:
    """Share the lowering with the replay of the sealed copy handoff."""
    root, output, compiler = root.resolve(), output.absolute(), compiler.resolve(strict=True)
    captured, paths, source_record, outputs = _checked_sources_detail(root, prepared)
    provenance, provenance_files = compiler_provenance.read(compiler, lock=lock)
    arguments, inputs = _target_inputs(compiler)
    table = root / dialect.TABLE_PATH
    table_sha256 = digest(table)
    if dialect._load(root) != dialect.TABLE:
        raise PackageError("standalone copy package assembler loaded a different dialect table")
    protected = [*(root / name for name in captured), *paths.values(), compiler, table,
                 *(Path(name) for name in (*inputs, *provenance_files))]
    names = {TARGET_RECORD, TARGET_STREAM}
    destinations = _destinations(output, names, protected)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".copy-package-target-", dir=output.parent) as directory:
        staged = Path(directory)
        for relative, raw in outputs.items():
            path = staged / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        source = staged / UNIT
        compiled = compiler_diff.compile_c([str(compiler), *arguments, "-fverifiedos-typed",
                                            f"-I{staged / 'include'}"], source, staged / "build")
        if compiled.exit_code or compiled.stream is None:
            raise PackageError(f"standalone copy package compilation failed: {compiled.diagnostics}")
        _check_preprocessed_headers(compiled.preprocessed.path, source,
                                    {*(staged / name for name in outputs), *(Path(name) for name in inputs)})
        if any((staged / name).read_bytes() != raw for name, raw in outputs.items()):
            raise PackageError("standalone copy package snapshot changed during compilation")
        core = compiled.stream.encode("utf-8")
        if digest_bytes(core) != compiled.stream_sha256:
            raise PackageError("standalone copy package emission is not UTF-8")
        stream = b"\n".join([core, *(outputs[name] for name in ADAPTERS)])
        assembler = asm.Assembler(compiler_diff.normalize(stream.decode("utf-8")), "standalone copy package")
        sections, symbols, _ = assembler.assemble(record_sites=True)
        entries: dict[str, int] = {}
        for name in copy_envelope.PUBLIC_ENTRIES:
            symbol = symbols.get(name)
            if symbol is None or symbol[0] != ".text":
                raise PackageError(f"standalone copy package assembly lacks executable public symbol {name}")
            entries[name] = symbol[1] - assembler.text_base

    record: dict[str, object] = {
        "format": "verifiedos-copy-package-target-1", "member": "copy-service",
        "source_record_sha256": digest_bytes(_encoded(source_record)),
        "compiler_provenance": provenance, "compiler_receipts_sha256": provenance_files,
        "compiler_inputs_sha256": inputs, "preprocessed_sha256": compiled.preprocessed.sha256,
        "components_sha256": {"compiled_c": compiled.stream_sha256,
                              **{name: digest_bytes(outputs[name]) for name in ADAPTERS}},
        "assembly_sha256": digest_bytes(stream),
        "assembly_observation": {
            "dialect_table_sha256": table_sha256,
            "instructions": len(assembler.sites),
            "public_entry_offsets": entries,
            "sections": {section.name: {"address": section.addr, "bytes": len(section.data),
                                        "sha256": digest_bytes(section.data)} for section in sections},
        },
        "installed_entry_set": None, "production_admission": False,
    }
    _destinations(output, names, protected)
    if (check(root, prepared) != source_record or digest(table) != table_sha256
            or _target_inputs(compiler) != (arguments, inputs)
            or compiler_provenance.read(compiler, lock=lock) != (provenance, provenance_files)):
        raise PackageError("standalone copy package inputs changed during target emission")
    output.mkdir(parents=True, exist_ok=True)
    with atomic_path(destinations[TARGET_STREAM]) as pending:
        pending.write_bytes(stream)
    if destinations[TARGET_STREAM].read_bytes() != stream:
        raise PackageError("standalone copy package assembly changed before record publication")
    encoded = _encoded(record)
    with atomic_path(destinations[TARGET_RECORD]) as pending:
        pending.write_bytes(encoded)
        if pending.read_bytes() != encoded:
            raise PackageError("standalone copy package record was incompletely written")
    return record


def check_syntax(root: Path, prepared: Path, work: Path) -> dict[str, object]:
    """Check the verified C unit on a private native snapshot and bind the result."""
    captured, paths, record, outputs = _checked_sources_detail(root, prepared)
    work = work.resolve()
    if work.is_relative_to(prepared.resolve()):
        raise PackageError("native syntax scratch directory is inside the prepared package")
    selected = copy_service.c_compiler()
    if selected is None:
        raise PackageError("native C compiler missing")
    compiler = Path(selected).resolve(strict=True)
    compiler_sha = digest(compiler)
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="copy-package-syntax-", dir=work) as directory:
        staged = Path(directory)
        for relative, raw in outputs.items():
            path = staged / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        version = subprocess.run([str(compiler), "--version"], cwd=staged, capture_output=True,
                                 encoding="utf-8", errors="replace", timeout=60, check=False)
        if version.returncode != 0 or not version.stdout.strip():
            raise PackageError("native C compiler version probe failed")
        command = [str(compiler), *copy_service.CFLAGS, "-fsyntax-only", "-I", "include", "src/package_unit.c"]
        done = subprocess.run(command, cwd=staged, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=60, check=False)
        for relative, raw in outputs.items():
            if (staged / relative).read_bytes() != raw:
                raise PackageError(f"native syntax source changed during compilation: {relative}")
    if digest(compiler) != compiler_sha:
        raise PackageError("native syntax compiler or prepared package changed during compilation")
    for name, blob in outputs.items():
        if not paths[name].is_file() or digest(paths[name]) != digest_bytes(blob):
            raise PackageError(f"prepared copy package output differs: {name}")
    if not paths[RECORD].is_file() or paths[RECORD].read_bytes() != _encoded(record):
        raise PackageError("prepared copy package record changed during checking")
    _stable(root, captured, verify_closure=True)
    return {
        "format": "verifiedos-copy-package-native-syntax-control-1",
        "scope": "strict native C syntax only",
        "root": str(root.resolve()),
        "source_record_sha256": digest_bytes(_encoded(record)),
        "compiler": str(compiler), "compiler_sha256": compiler_sha, "compiler_version": version.stdout,
        "command": command, "working_directory": str(staged),
        "returncode": done.returncode, "stdout": done.stdout, "stderr": done.stderr,
        "target_emission": False, "production_admission": False,
    }
