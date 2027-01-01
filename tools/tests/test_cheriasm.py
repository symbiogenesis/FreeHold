# SPDX-License-Identifier: Apache-2.0
"""Bind the shared assembler, instruction table and ELF tools to the offline pin."""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from cheriasm import asm, dialect, image, pin
from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import asm as local_asm
from vos import assembly_sources, cheriasm_pin, corpus, receipts
from vos import dialect as local_dialect
from vos import image as local_image


def _source_inventory() -> None:
    index = corpus.read_index(TOOLS.parent)
    ensure(assembly_sources.PIN in index.indexed
           and not any(name.startswith("tools/cheriasm/") for name in index.files),
           "Git must track the CheriAsm pin and leave its package untracked")
    pin.verify(TOOLS)
    manifest = json.loads((TOOLS.parent / assembly_sources.PIN).read_bytes())
    expected = ("tools/cheriasm-pin.json", *(f"tools/cheriasm/{name}" for name in sorted(manifest["files"])))
    ensure(expected == assembly_sources.PACKAGE, "assembly receipts must cover the complete pinned package")
    ensure(assembly_sources.PACKAGE_DATA == (assembly_sources.PIN, "tools/cheriasm/py.typed"),
           "Python import closures also need the pin and typing marker")


def _refused(tools: Path) -> None:
    try:
        cheriasm_pin.prepare(tools)
    except ValueError:
        return
    raise AssertionError("accepted an invalid CheriAsm pin or cache")


def _prepare() -> None:
    manifest = json.loads((TOOLS / "cheriasm-pin.json").read_bytes())
    files = {f"src/cheriasm/{name}": (TOOLS / "cheriasm" / name).read_text(encoding="utf-8")
             for name in manifest["files"]}
    with (sandbox_tree(files) as repo, sandbox_tree({".gitignore": "/tools/cheriasm/\n"}) as root,
          patch.dict(os.environ, CHERIASM_REPO=str(repo), CHERIASM_OFFLINE="1")):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "--no-gpg-sign", "-qm", "fixture package"], cwd=repo, check=True)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
        (repo / "src/cheriasm/asm.py").write_bytes(b"uncommitted bytes")
        tools = root / "tools"
        tools.mkdir()
        pin_path = tools / "cheriasm-pin.json"
        pin_path.write_text(json.dumps({**manifest, "revision": revision}), encoding="utf-8")
        (tools / "cheriasm/__pycache__").mkdir(parents=True)
        with patch.dict(os.environ, GIT_DIR=str(root / ".git"), GIT_WORK_TREE=str(root)):
            ensure(cheriasm_pin.prepare(tools) == revision, "use pinned Git blobs despite edits or Git hooks")
        hashes = receipts.inputs(root, *assembly_sources.PACKAGE)
        ensure(set(hashes) == set(assembly_sources.PACKAGE), "ignored sources must remain in receipts")
        with patch.object(subprocess, "run", side_effect=AssertionError("unexpected Git invocation")):
            ensure(cheriasm_pin.prepare(tools) == revision, "cached package must work offline")
            extra = tools / "cheriasm/other.py"
            extra.write_bytes(b"")
            _refused(tools)
            extra.unlink()
            (tools / "cheriasm/asm.py").write_bytes(b"corrupt")
            _refused(tools)


def _guest_recipes() -> None:
    """Verilator metadata must be readable before installing any tools or assembler."""
    probe = """
import sys
sys.path.insert(0, sys.argv[1])
sys.modules["vos.assembly_sources"] = None
from ci import bootstrap_guest
print(bootstrap_guest.recipe_identity(bootstrap_guest.TOOLCHAINS))
"""
    from ci import bootstrap_guest

    identity = subprocess.check_output([sys.executable, "-I", "-S", "-B", "-c", probe, str(TOOLS)],
                                       text=True, timeout=30)
    ensure(identity.strip() == bootstrap_guest.recipe_identity(bootstrap_guest.TOOLCHAINS),
           "an assembler-free bootstrap must derive the same recipe identity")


def _consumer() -> None:
    unit = local_asm.Assembler("start: call start", "unit.s")
    ensure(isinstance(unit, asm.Assembler) and unit.isa is local_dialect.ISA
           and unit.isa == dialect.load(TOOLS.parent / local_dialect.TABLE_PATH),
           "assembler must use the local Sail table")
    sections, symbols, entry = unit.assemble(record_sites=True)
    site, = unit.sites
    ensure(site == asm.Site("unit#00000", entry, "cjal", 0xEF, 1, ".text"),
           "symbol expansion and site identity")
    ensure(local_image.elf_bytes is image.elf_bytes
           and local_image.read_fixed_loads is image.read_fixed_loads,
           "one shared physical image format")
    elf = local_image.elf_bytes(sections, symbols, entry)
    ensure(local_image.elf_bytes(*unit.assemble()) == elf and not unit.sites,
           "default assembly skips the map, clears prior sites and preserves the ELF")
    loads = local_image.read_fixed_loads(elf, allow_empty_loads=True)
    ensure(loads.entry == entry and loads.segments[0].data == site.word.to_bytes(4, "little"),
           "physical load agrees with the assembled site")


def cases() -> list[Case]:
    return [Case("offline CheriAsm source identity", _source_inventory),
            Case("guest recipes require no assembler", _guest_recipes),
            Case("preparing ignored CheriAsm from a local Git pin", _prepare),
            Case("shared assembler, local table and shared ELF", _consumer)]
