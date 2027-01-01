# SPDX-License-Identifier: Apache-2.0
"""Check every host exception against the command's actual handler or help text.

The [command table](../vos/commands.py#COMMANDS) declares which subcommands
and help flags bypass WSL. Each must work on both platforms. This also checks
the handler's own toolchain selection after dispatch.

Operational declarations are exercised with arguments that reach their handlers:
argparse's successful help exit alone cannot establish a handler's lane. Explicit
help-only declarations are checked for their usage text and successful exit, which
establishes only that help answers on the declared lane.

The command modules are imported once in this test module's worker process. The
runner isolates its patches and redirected streams from other test modules.
"""

import gzip
import hashlib
import io
import json
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from functools import partial
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
from itertools import product
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, cast
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_boot_attachments import _attached_recipe
from tests.test_boot_chain import _chain_reports
from tests.test_boot_crypto import _shard, _staged_root
from tests.test_composition import _graph_image
from tests.test_fixed_composition import fixture_recipe as _fixed_recipe
from tests.test_fixed_composition import fixture_store as _fixed_store
from vos import (
    admission,
    admission_production,
    boot,
    boot_crypto_target,
    composer,
    composition_staged,
    copy_package_sources,
    copy_q25bb_client,
    fixed_composition,
    holdfast_pin,
    kernelrun,
    rtltrace,
    rvfi,
    source_bindings,
    vector_bitcount,
)
from vos import composition as production
from vos.commands import BY_NAME, COMMANDS, LANE_REFERENCE, help_declarations, lane_reference
from vos.planner import core as memory_planner

if TYPE_CHECKING:
    from collections.abc import MutableMapping

    from vos.commands import Command

_ROOT = TOOLS.parent
_README = TOOLS / "README.md"

# Import each command with host exceptions once, as the dispatcher does.
_MODULES: dict[str, ModuleType] = {
    command.name: import_module(command.module)
    for command in COMMANDS if command.host_exceptions
}

# What one declared subcommand has to be handed to reach its handler. A scratch
# directory is passed in because three of them write something, and a run that wrote
# into the checkout would be a test with a side effect on the tree every other case
# reads.
type Argv = Callable[[Path], list[str]]


def _trivial_schema(scratch: Path) -> list[str]:
    """A schema and a config that agree, authored here rather than taken from the tree.

    The shipped configurations are validated against the *generated* schema, which is a
    build artifact and so absent on a lane that has never built. What this case decides
    is that the subcommand answers at all, and a two-key pair decides that without
    making the case depend on a tree the host cannot produce.
    """
    schema = scratch / "schema.json"
    config = scratch / "config.json"
    schema.write_text(
        json.dumps({"type": "object", "properties": {"a": {"type": "integer"}}}),
        encoding="utf-8", newline="")
    config.write_text(json.dumps({"a": 1}), encoding="utf-8", newline="")
    return [str(schema), str(config)]


def _copy_package_fixture(scratch: Path) -> list[str]:
    for relative in copy_package_sources.source_paths(_ROOT):
        target = scratch / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_ROOT / relative, target)
    return ["--output", str(scratch / "prepared-copy")]


def _placement_export(scratch: Path) -> list[str]:
    (scratch / "proofs").mkdir(exist_ok=True)
    (scratch / "tools" / "generated").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(_ROOT / "proofs" / "MemoryPlan.v", scratch / "proofs" / "MemoryPlan.v")
    return []


def _portable_plan(action: str, scratch: Path) -> list[str]:
    raw = {"name": "lane-route", "pools": [{"id": "p", "capacity": 4}],
           "buffers": [{"id": "a", "size": 2, "allowed_pools": ["p"],
                        "intervals": [[0, 1]]}]}
    placement = [{"id": "a", "pool": "p", "offset": 0}]
    instance = scratch / "portable-instance.json"
    candidate = scratch / "portable-placement.json"
    evidence = scratch / "portable-evidence.json"
    instance.write_text(json.dumps(raw), encoding="utf-8", newline="")
    candidate.write_text(json.dumps(placement), encoding="utf-8", newline="")
    evidence.write_text(json.dumps(memory_planner.plan(
        memory_planner.parse_instance(raw), placement)), encoding="utf-8", newline="")
    common = ["--instance", str(instance)]
    if action == "plan":
        return [*common, "--baseline", str(candidate)]
    if action == "check":
        return [*common, "--candidate", str(candidate)]
    if action == "verify":
        return [*common, "--evidence", str(evidence)]
    return [*common, "--work-budget", "8"]


def _rtl_frame(scratch: Path) -> list[str]:
    """One retirement, as the golden trace and as an RTL frame that agree on it."""
    reference = scratch / "golden.trace"
    frame = scratch / "rtl.frame"
    reference.write_text("I 0 0000000080000000 00100293\nX 5 0 0000000000000001\n",
                         encoding="utf-8", newline="")
    frame.write_text(rtltrace.encode([rtltrace.Retire(rvfi.Execution(
        wire=rtltrace.WIRE, pc_rdata=0x80000000, pc_wdata=0x80000004, insn=0x00100293,
        rd_addr=5, rd_wdata=1))]), encoding="utf-8", newline="")
    return [str(frame), str(reference)]


def _kernel_vectors(scratch: Path) -> list[str]:
    """One line of each `kt` family the reader decides, over one declared frame and image.

    The verdict bits are the reader's own, found by trying each assignment, because
    this run asks whether `kernel reader` answers on this lane; whether the reader
    agrees with KernelInstance.v is `kernel check`'s question, over generated vectors.
    """
    regs = " ".join("0/0" for _ in range(kernelrun.REGISTER_COUNT))
    head = ["kt d 0 1 10:20 0:30:40 1:50:60 2:70:80", "kt r 0:1:0 1:1:1 2:0:0",
            f"kt s 1 {regs} | 11 12 13"]
    lines = list(head)
    for family, body, width in (("c", "1 - -", 3), ("b", "1 -", 5), ("f", "0 -", 5),
                                ("run", "0 1 1 - - | - | -", 1)):
        for bits in product("01", repeat=width):
            line = f"kt {family} {body} -> {' '.join(bits)}"
            if not kernelrun.check_vectors([*head, line])[1]:
                lines.append(line)
                break
        else:
            raise AssertionError(f"no verdict assignment agrees with the reader on kt {family}")
    vectors = scratch / "kernel-vectors.txt"
    vectors.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="")
    return ["--vectors", str(vectors)]


def _memory_encoding(scratch: Path) -> list[str]:
    instance = scratch / "encoding-instance.json"
    instance.write_text(json.dumps({
        "name": "lane-encoding", "pools": [{"id": "a", "capacity": 1}],
        "buffers": [{"id": "x", "size": 1, "allowed_pools": ["a"], "intervals": [[0, 1]]}],
    }), encoding="utf-8", newline="")
    return ["--instance", str(instance), "--bound", "0", "--json"]


def _composition_fixture(scratch: Path) -> list[str]:
    composition = composer.reference_fixture(_ROOT)
    (scratch / "descriptors.json").write_bytes(composer.canonical_bytes(composer.document(composition)))
    return ["descriptors.json", "--output", "out/graph.json"]


def _fixed_check_fixture(scratch: Path) -> list[str]:
    source = _fixed_recipe(scratch)
    fixed_composition.compose(scratch, source, "out/native-packages", "out/fixed-existing.elf")
    return [source, "--image", "out/fixed-existing.elf"]


def _fixed_boot_fixture(scratch: Path) -> list[str]:
    shutil.copytree(_ROOT / "tools/boot", scratch / "tools/boot", dirs_exist_ok=True)
    configuration = scratch / "model/config/verifiedos.json"
    configuration.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(_ROOT / "model/config/verifiedos.json", configuration)
    return ["--out", "out/fixed-boot-lane-fixture"]


def _source_binding_fixture(scratch: Path) -> list[str]:
    """The fixed-path inventory writer receives a complete private source tree."""
    paths = {name for view in source_bindings.GROUPS for name in source_bindings.sources(view)}
    paths.update((*source_bindings.PACKAGE_FILES.values(), source_bindings.COMPOSITION))
    for relative in paths:
        destination = scratch / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_ROOT / relative, destination)
    return []


_PRODUCTION_COPIED: set[Path] = set()


def _production_fixture(action: str, scratch: Path) -> list[str]:
    """Exercise host dispatch using bound declarations with unresolved target slots."""
    raw = json.loads((_ROOT / production.EXAMPLE).read_bytes())
    paths = {production.EXAMPLE, raw["roster"], raw["configuration"]["path"], *production.PRODUCERS}
    for member in raw["members"]:
        paths.update(ref["path"] for ref in member["sources"])
        for ref in (member["descriptor"], member["derivation"]["source"]):
            if ref is not None:
                paths.add(ref["path"])
        package = production._package(_ROOT, member)
        if package is not None:
            paths.update(ref["path"] for ref in production._package_sources(package))
    for producer in raw["producers"]:
        paths.update(ref["path"] for ref in producer["sources"])
    for relative in paths:
        destination = scratch / relative
        if relative != production.EXAMPLE and destination in _PRODUCTION_COPIED and destination.exists():
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_ROOT / relative, destination)
        if relative != production.EXAMPLE:
            _PRODUCTION_COPIED.add(destination)
    if action == "routes":
        return [production.EXAMPLE, "--production"]
    if action == "promote":
        return [production.EXAMPLE]
    if action == "check-project":
        production.emit(scratch, production.EXAMPLE, "out/production-projections")
    return [production.EXAMPLE, "--output", "out/production-projections"]


def _production_build_fixture(action: str, scratch: Path) -> list[str]:
    """Drive the file-backed handler with explicitly synthetic byte products."""
    _production_fixture("project", scratch)
    raw = json.loads((scratch / production.EXAMPLE).read_bytes())
    relative = f"out/lane-{action}"
    directory = scratch / relative
    directory.mkdir(parents=True)
    raw["graph"] = {"type_count": 0, "intent_count": 0, "world_count": 0,
                    "inventory": [], "verified_parsers": [], "ring_depth_ceiling": 0}
    artifacts = {}
    for member in raw["members"]:
        descriptor = f"{relative}/{member['id']}.json"
        (scratch / descriptor).write_bytes(composer.canonical_bytes({
            "package_id": member["package_id"], "desc_manifest": 0, "desc_edges": []}))
        member["descriptor"] = production.reference(scratch, descriptor)
        if member["id"] not in {"composer", "admission"}:
            path = f"{relative}/{member['id']}.bin"
            (scratch / path).write_bytes(f"test-only lane bytes for {member['id']}".encode())
            artifacts[member["artifact_slot"]] = path
    (scratch / production.EXAMPLE).write_bytes(composer.canonical_bytes(raw))
    evaluated = production._graph(scratch, raw, boot.load_roster(scratch, boot.CONTRACT))
    if evaluated is None:
        raise AssertionError("synthetic lane graph is unresolved")
    graph = evaluated.data
    memory = boot.regions(scratch / raw["configuration"]["path"])[0]
    raw["graph_placement"] = {"base": hex(memory.base + 4096), "bytes": len(graph)}
    (scratch / production.EXAMPLE).write_bytes(composer.canonical_bytes(raw))
    outputs = production.emit(scratch, production.EXAMPLE, f"{relative}/projections")
    (directory / "graph.json").write_bytes(graph)
    _graph_image(scratch, f"{relative}/image.elf", graph)
    (directory / "artifact-paths.json").write_bytes(composer.canonical_bytes(artifacts))
    args = [production.EXAMPLE, "--projections", f"{relative}/projections",
            "--graph", f"{relative}/graph.json", "--image", f"{relative}/image.elf"]
    if action == "build-record":
        return [*args, "--artifacts", f"{relative}/artifact-paths.json", "--output", f"{relative}/record.json"]
    record = production.build_record(scratch, production.EXAMPLE,
        {name: (directory / "projections" / name).read_bytes() for name in outputs},
        {slot: production.reference(scratch, path) for slot, path in artifacts.items()},
        production.reference(scratch, f"{relative}/image.elf"), graph)
    (directory / "record.json").write_bytes(composer.canonical_bytes(record))
    return [*args, "--record", f"{relative}/record.json"]


def _staged_production_fixture(scratch: Path) -> list[str]:
    _production_fixture("project", scratch)
    fw_marker = scratch / "firmware"
    if fw_marker not in _PRODUCTION_COPIED or not fw_marker.exists():
        shutil.copytree(_ROOT / "firmware", fw_marker, dirs_exist_ok=True)
        _PRODUCTION_COPIED.add(fw_marker)
    for relative in composition_staged.INSPECTORS:
        destination = scratch / relative
        if destination in _PRODUCTION_COPIED and destination.exists():
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_ROOT / relative, destination)
        _PRODUCTION_COPIED.add(destination)
    return [production.EXAMPLE, "--output", "out/historical-composition.json"]


def _staged_mmode_fixture(scratch: Path) -> list[str]:
    _staged_production_fixture(scratch)
    source, catalog = "out/historical-composition.json", "out/boot-products.json"
    composition_staged.bind_boot_chain(scratch, production.EXAMPLE, source)
    composition_staged.export_boot_products(scratch, source, catalog)
    return [source, "--products", catalog, "--output", "out/mmode-byte-export.json"]


def _production_admission_fixture(action: str, scratch: Path) -> list[str]:
    """Reach each production handler with a valid, deliberately refused generation."""
    built = _production_build_fixture(f"admission-{action}", scratch)
    paths = {built[index]: built[index + 1] for index in range(1, len(built), 2)}
    for relative in admission_production.CHECKERS:
        destination = scratch / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_ROOT / relative, destination)
    output = Path(paths["--record"]).with_name("admission-refusal.json").as_posix()
    if action == "production-record":
        return [built[0], "--projections", paths["--projections"],
                "--build-record", paths["--record"], "--image", paths["--image"],
                "--graph", paths["--graph"], "--out", output]
    record = admission_production.make_record(scratch, built[0], paths["--projections"],
        paths["--record"], paths["--image"], paths["--graph"])
    admission_production.publish_record(scratch, record, output)
    return [output]


def _admission_fixture(scratch: Path) -> list[str]:
    shutil.copytree(_ROOT / "tools" / "boot", scratch / "tools" / "boot", dirs_exist_ok=True)
    _attached_recipe(scratch)
    (scratch / "image.bin").write_bytes(b"fixture image")
    (scratch / "graph.json").write_bytes(b"fixture graph")
    return ["tools/boot/admission-request.json", "--roster", "tools/boot/fixture-roster.json",
            "--image", str(scratch / "image.bin"), "--graph", str(scratch / "graph.json"),
            "--out", str(scratch / "admission-record.json")]


def _signature_shards(scratch: Path) -> list[str]:
    """One consistent interface receipt per signature interface, for `join` to compose."""
    reports: list[str] = []
    for mode in boot_crypto_target.MODES:
        report = scratch / "signature-shards" / mode / "report.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(_shard(mode)), encoding="utf-8", newline="")
        reports.append(str(report))
    return ["--out", str(scratch / "signature-campaign"), *reports]


def _python_preparation(scratch: Path) -> list[str]:
    """A standalone owner with the reviewed formatter settings and one sorted file."""
    tools = scratch / "tools"
    tools.mkdir(exist_ok=True)
    for name in ("pyproject.toml", "ruff.toml"):
        shutil.copyfile(TOOLS / name, tools / name)
    (tools / "selected.py").write_text("import os\n", encoding="utf-8")
    return ["--check", "--path", "tools/selected.py"]


def _vector_artifacts(scratch: Path) -> list[str]:
    """Only command portability is checked here; oracle behavior has its own controls."""
    for artifact, emit in ((vector_bitcount.SAIL, vector_bitcount.emit_sail),
                           (vector_bitcount.CORPUS, vector_bitcount.emit_corpus)):
        path = scratch / artifact
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(emit(scratch), encoding="utf-8", newline="\n")
    return []


def _holdfast_pin_fixture(action: str, scratch: Path) -> list[str]:
    """Build a hermetic HoldFast pin owner, retained bundles, docs, and Git repo in scratch."""
    pin_dir = scratch / f"holdfast-pin-{action}"
    pin_dir.mkdir(parents=True, exist_ok=True)
    if action == "readiness":
        from tests.test_holdfast_q35 import _fixture as _q35_fixture
        from tests.test_holdfast_readiness import _copy_pin_checkout

        # Readiness now joins the full retained target/parity records; use the
        # active evidence fixture rather than an incomplete synthetic handoff.
        root = pin_dir / "FreeHold"
        _q35_fixture(root, holdfast_pin.load_pin(_ROOT))
        _copy_pin_checkout(root, historical=True)
        return []
    hf_repo = scratch / "holdfast-shared-repo"
    if not (hf_repo / ".git").exists():
        hf_repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(hf_repo), "init", "-q"], check=True, timeout=30)
        subprocess.run(["git", "-C", str(hf_repo), "config", "user.email", "test@example.com"], check=True, timeout=30)
        subprocess.run(["git", "-C", str(hf_repo), "config", "user.name", "Test"], check=True, timeout=30)
        (hf_repo / "REUSE.toml").write_text("version = 1\n", encoding="utf-8")
        (hf_repo / "LICENSES").mkdir(exist_ok=True)
        (hf_repo / "LICENSES/Apache-2.0.txt").write_text("Apache-2.0\n", encoding="utf-8")
        (hf_repo / "tools/toolchain").mkdir(parents=True, exist_ok=True)
        menhir_rev = "3" * 40
        (hf_repo / "tools/toolchain/menhir_fork.py").write_text(
            f'SOURCE_REVISION = "{menhir_rev}"\n', encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(hf_repo), "add", "."], check=True, timeout=30)
        subprocess.run(["git", "-C", str(hf_repo), "commit", "-q", "-m", "init"], check=True, timeout=30)
    rev = subprocess.check_output(["git", "-C", str(hf_repo), "rev-parse", "HEAD"], text=True, timeout=30).strip()
    reuse_sha = hashlib.sha256((hf_repo / "REUSE.toml").read_bytes()).hexdigest()
    lic_tree = subprocess.check_output(["git", "-C", str(hf_repo), "rev-parse", "HEAD:LICENSES"], text=True, timeout=30).strip()

    vos_root = pin_dir / "FreeHold"
    cfg_dir = vos_root / "model" / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_bytes = (
        json.dumps(
            {
                "memory": {
                    "physaddr_bits": 36,
                    "regions": [
                        {
                            "base": {"len": 64, "value": "0x80000000"},
                            "size": {"len": 64, "value": "0x80000000"},
                            "attributes": {
                                "mem_type": "MainMemory",
                                "writable": True,
                                "executable": True,
                                "memory_class": {"Some": "FirstClass"},
                            },
                        }
                    ],
                }
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    (cfg_dir / "verifiedos.json").write_bytes(cfg_bytes)
    profile_sha = hashlib.sha256(cfg_bytes).hexdigest()
    ccomp_sha = "a" * 64
    sim_sha = "b" * 64

    handoff_body: dict[str, object] = {
        "schema": 1,
        "git_revision": rev,
        "artifact_accepted": False,
        "production_admission": False,
        "full_machine_refinement_closed": False,
        "deployed_claims": {
            "Q25ba": {
                "entry_descriptor_validity": False,
                "packet_functional_result": False,
                "returned_view_authority": False,
            },
            "Q25bb": {
                "copy_service_exact_image_admission": False,
                "copy_service_installed_wiring": False,
                "copy_service_target_envelopes": False,
            },
        },
        "verifiedos_tools": {
            "ccomp": {"sha256": ccomp_sha},
            "simulator": {"sha256": sim_sha},
            "profile": {"sha256": profile_sha},
        },
    }
    handoff_canonical = json.dumps(
        handoff_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    handoff_body["manifest_sha256"] = hashlib.sha256(handoff_canonical).hexdigest()

    ev_root = vos_root / holdfast_pin.EVIDENCE_REL
    replays: dict[str, dict[str, str]] = {}
    bundles_files: tuple[tuple[str, str, dict[str, bytes]], ...] = (
        (
            "q25ba",
            "holdfast-q25ba-test",
            {
                "comparison.json": (json.dumps({"producer_revision": rev}, indent=2) + "\n").encode("utf-8"),
                "verifiedos-handoff.json.gz": gzip.compress(
                    (json.dumps(handoff_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
                ),
                "bindings.json": (
                    json.dumps({
                        "execution_inputs": {
                            "files": {
                                "ccomp": {"sha256": ccomp_sha},
                                "simulator": {"sha256": sim_sha},
                                "profile": {"sha256": profile_sha},
                            }
                        }
                    }, indent=2) + "\n"
                ).encode("utf-8"),
                "protected-entry-report.json": (
                    json.dumps({
                        "producer_revision": rev,
                        "producers": {
                            "ccomp": {"sha256": ccomp_sha},
                            "simulator": {"sha256": sim_sha},
                            "configuration": {"sha256": profile_sha},
                        },
                        "cases": {
                            "overlap": {"guard_memory_events": 0, "outcome": "FramingShort"},
                            "short": {"guard_memory_events": 0, "outcome": "FramingShort"},
                            "truncated": {"guard_memory_events": 0, "refusal_pc": 2147484420},
                        },
                    }, indent=2) + "\n"
                ).encode("utf-8"),
            },
        ),
        (
            "q25bb",
            "holdfast-q25bb-test",
            {
                "comparison.json": (
                    json.dumps({"holdfast_revision": rev, **copy_q25bb_client.NON_ACCEPTANCE_FLAGS}, indent=2) + "\n"
                ).encode("utf-8"),
                "adapter-footprint.json": (
                    json.dumps({"compiler_sha256": ccomp_sha, "simulator_sha256": sim_sha}, indent=2) + "\n"
                ).encode("utf-8"),
                "report.json": (
                    json.dumps({
                        "compiler_sha256": ccomp_sha,
                        "simulator_sha256": sim_sha,
                        "profile_sha256": profile_sha,
                    }, indent=2) + "\n"
                ).encode("utf-8"),
                "holdfast-qualification.json": (
                    json.dumps({
                        "revised_adapter_target_replay": {"ccomp_sha256": ccomp_sha},
                        "frozen_c_client": {"compcert": {"ccomp_sha256": ccomp_sha}},
                    }, indent=2) + "\n"
                ).encode("utf-8"),
            },
        ),
        (
            "q35",
            "holdfast-q35-test",
            {
                "report.json": (
                    json.dumps({
                        "holdfast": {"revision": rev},
                        "emitter_preflight": {"model_inputs": {"configuration_sha256": profile_sha}},
                    }, indent=2) + "\n"
                ).encode("utf-8"),
            },
        ),
    )
    for kind, bdir, members in bundles_files:
        d = ev_root / bdir
        d.mkdir(parents=True, exist_ok=True)
        files_meta: dict[str, dict[str, object]] = {}
        for rel, raw in members.items():
            (d / rel).write_bytes(raw)
            files_meta[rel] = {
                "path": rel,
                "encoding": "identity",
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        manifest = json.dumps({"files": files_meta}, indent=2, sort_keys=True) + "\n"
        mpath = d / "manifest.json"
        mpath.write_text(manifest, encoding="utf-8")
        replays[kind] = {
            "path": f"{bdir}/manifest.json",
            "sha256": hashlib.sha256(mpath.read_bytes()).hexdigest(),
        }

    url = "https://github.com/symbiogenesis/VelaLang"
    doc_texts = {
        "PLAN.md": (
            f"at revision `{rev}` as the first HoldFast consumer "
            f"[{replays['q25ba']['path']}]({holdfast_pin.EVIDENCE_REL}/{replays['q25ba']['path']}) "
            f"SHA256 `{replays['q25ba']['sha256']}` "
            f"[{replays['q25bb']['path']}]({holdfast_pin.EVIDENCE_REL}/{replays['q25bb']['path']}) "
            f"SHA256 `{replays['q25bb']['sha256']}` "
            f"[Q25ba]({url}/blob/{rev}/PLAN.md#q25ba)\n"
        ),
        "THIRD-PARTY.md": f"[REUSE]({url}/blob/{rev}/REUSE.toml)\n",
        "docs/assurance/sail-memory-bindings.md": (
            f"[Q35](../implementation/retained-evidence/{replays['q35']['path']}) "
            f"SHA256 `{replays['q35']['sha256']}`\n"
        ),
        "docs/implementation/comparisons/resident-backend-distribution.md": (
            f"revision [`{rev[:7]}`]({url}/tree/{rev})\n"
        ),
    }
    for rel, content in doc_texts.items():
        p = vos_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    (vos_root / "tools").mkdir(parents=True, exist_ok=True)
    holdfast_pin.write_pin(vos_root, {
        "schema": holdfast_pin.SCHEMA,
        "repository_url": url,
        "revision": rev,
        "previous_revision": rev,
        "reuse_toml_sha256": reuse_sha,
        "licenses_tree_oid": lic_tree,
        "menhir_fork_revision": "3" * 40,
        "pinned_documents": list(doc_texts),
        "replays": replays,
        "historical_replays": [],
    })
    if action in {"publish", "update"}:
        next_rev = "4" * 40
        staging = pin_dir / "staging"
        bundle_dir = staging / "holdfast-q35-next"
        bundle_dir.mkdir(parents=True, exist_ok=True)
        (bundle_dir / "report.json").write_text(
            json.dumps({"holdfast": {"revision": next_rev}}, indent=2) + "\n",
            encoding="utf-8",
        )
        staging_manifest = staging / "staging.json"
        staging_manifest.write_text(
            json.dumps({
                "schema": "verifiedos-holdfast-pin-staging/1",
                "previous_revision": rev,
                "target_revision": next_rev,
                "reuse_toml_sha256": reuse_sha,
                "licenses_tree_oid": lic_tree,
                "menhir_fork_revision": "3" * 40,
                "results": {},
                "bundles": {
                    "q35": {
                        "bundle_name": "holdfast-q35-next",
                        "note_rel": "docs/assurance/sail-memory-bindings.md",
                        "label": "Native Q35 handoff",
                        "members": [
                            {"source_rel": "holdfast-q35-next/report.json", "path": "report.json", "encoding": "identity"},
                        ],
                    },
                },
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        return ["--staging" if action == "publish" else "--from-staging", str(staging_manifest)]
    if action == "status":
        return ["--holdfast", str(hf_repo)]
    if action == "sync":
        return ["--dry-run"]
    if action == "packet-package":
        from tests.test_composition_packet import CALL_LAYOUT_PATH, _write_protected_dir

        pdir = pin_dir / "protected-fixture"
        _write_protected_dir(pdir)
        declaration = vos_root / CALL_LAYOUT_PATH.relative_to(_ROOT)
        declaration.parent.mkdir(exist_ok=True)
        shutil.copyfile(CALL_LAYOUT_PATH, declaration)
        return ["--protected-dir", str(pdir), "--compose-dir", "out/packet-pkg", "--json"]
    return []


_RUNS: dict[tuple[str, str], Argv] = {
    ("prepare", "python"): _python_preparation,
    ("vector-bitcount", "emit"): _vector_artifacts,
    ("vector-bitcount", "check"): _vector_artifacts,
    ("model", "config-keys"): lambda _: [
        str(_ROOT / "model" / "config" / "verifiedos.json"),
        str(_ROOT / "model" / "config" / "verifiedos-v.json")],
    ("model", "validate-config"): _trivial_schema,
    # `cmd_asm` and `cmd_config_keys` take the paths as the caller spells them, so
    # these are absolute: a case's working directory is the runner's, not the root's.
    ("model", "asm"): lambda scratch: [
        str(_ROOT / "corpus" / "atomics.s"), str(scratch / "atomics.elf")],
    ("model", "freeze-emit"): lambda scratch: [
        "base-integer", "--out", str(scratch / "freeze")],
    ("rtl", "provenance"): lambda _: [],
    ("rtl", "filelist"): lambda _: [],
    ("oracle", "list"): lambda _: [],
    ("oracle", "emit"): lambda _: ["--spec", "capformat"],
    # `seed list` resolves its file against the root it finds for itself, so this one
    # is repository-relative by the subcommand's own contract.
    ("seed", "list"): lambda _: ["--file", "model/model/core/cap_common.sail"],
    ("testrig", "protocol"): lambda _: [],
    ("testrig", "adapt"): _rtl_frame,
    ("testrig", "bmc"): lambda _: [],
    ("placement", "export"): _placement_export,
    ("placement", "check"): lambda _: [],
    ("placement", "admit"): lambda _: [],
    ("placement", "search"): lambda _: ["--max-leaves", "1"],
    ("proofs", "headers"): lambda _: [],
    ("memory-planner", "plan"): partial(_portable_plan, "plan"),
    ("memory-planner", "check"): partial(_portable_plan, "check"),
    ("memory-planner", "solve"): partial(_portable_plan, "solve"),
    ("memory-planner", "verify"): partial(_portable_plan, "verify"),
    ("memory-planner", "demo"): lambda _: [],
    ("memory-planner", "contracts"): lambda _: [],
    ("memory-planner", "resources"): lambda _: [],
    ("memory-planner", "resource-proof"): lambda _: [],
    ("memory-planner", "structure-corpus"): lambda _: ["--two-stack-max-objects", "8"],
    ("memory-certificates", "encode"): _memory_encoding,
    ("boot", "roster"): lambda _: [],
    ("boot", "export-roster-copy"): lambda _: [],
    ("boot", "export-roster-storage"): lambda _: [],
    ("boot", "prepare-fixed-fixture"): _fixed_boot_fixture,
    ("copy-service", "prepare-package"): _copy_package_fixture,
    ("holdfast-pin", "status"): partial(_holdfast_pin_fixture, "status"),
    ("holdfast-pin", "check"): partial(_holdfast_pin_fixture, "check"),
    ("holdfast-pin", "readiness"): partial(_holdfast_pin_fixture, "readiness"),
    ("holdfast-pin", "packet-package"): partial(_holdfast_pin_fixture, "packet-package"),
    ("holdfast-pin", "sync"): partial(_holdfast_pin_fixture, "sync"),
    ("holdfast-pin", "publish"): partial(_holdfast_pin_fixture, "publish"),
    ("holdfast-pin", "update"): partial(_holdfast_pin_fixture, "update"),
    ("composer", "compose"): _composition_fixture,
    ("composer", "routes"): partial(_production_fixture, "routes"),
    ("composer", "package-store"): lambda scratch: [_fixed_store(scratch)],
    ("composer", "compose-fixed"): lambda scratch: [_fixed_recipe(scratch), "--output", "out/fixed-image.elf"],
    ("composer", "check-fixed"): _fixed_check_fixture,
    ("composer", "fixture"): lambda _: ["--output", "out/descriptor-fixture.json"],
    ("composer", "bind-sources"): _source_binding_fixture,
    ("composer", "compare"): lambda _: [],
    ("composer", "project"): partial(_production_fixture, "project"),
    ("composer", "bind-staged-boot-chain"): _staged_production_fixture,
    ("composer", "export-staged-mmode"): _staged_mmode_fixture,
    ("composer", "export-copy-install"): lambda _: [],
    ("composer", "check-project"): partial(_production_fixture, "check-project"),
    ("composer", "build-record"): partial(_production_build_fixture, "build-record"),
    ("composer", "check-build-record"): partial(_production_build_fixture, "check-build-record"),
    ("composer", "promote"): partial(_production_fixture, "promote"),
    ("admission", "record"): _admission_fixture,
    ("admission", "emit-reference"): lambda scratch: ["--out", str(scratch / "AdmissionComparison.v")],
    ("admission", "production-record"): partial(_production_admission_fixture, "production-record"),
    ("admission", "check-production-record"): partial(_production_admission_fixture, "check-production-record"),
    ("kernel", "reader"): _kernel_vectors,
    ("boot-handoff", "layout"): lambda _: [],
    # `chain-join` composes shard receipts written here, one per campaign job.
    ("boot-handoff", "chain-join"): lambda scratch: [
        "--out", str(scratch / "chain-campaign"), *_chain_reports(scratch)],
    # `verify` reads an isolated complete fixture, independent of historical staging.
    ("boot-crypto", "verify"): lambda _: [],
    ("boot-crypto", "join"): _signature_shards,
}


# Help flags are metadata rather than handwritten operational test fixtures.
_HELP_ONLY = help_declarations()
_RUNS.update({declaration: lambda _: [] for declaration in _HELP_ONLY})


# The one run whose subject is a gitlink. `rtl filelist` reads the imported core's
# manifest, which a checkout that has initialized no submodule does not hold, and the CI
# clone is that checkout by design. Its answer there is the absence named and exit 1,
# which is an answer given on this lane about the tree and not a refusal of the lane, so
# the case accepts it in that one form only: any other nonzero exit, from this run or
# any other, is still the failure it always was.
_ABSENT_GITLINK = "is not in this checkout"
_READS_A_GITLINK: frozenset[tuple[str, str]] = frozenset({("rtl", "filelist")})


def _declared() -> set[tuple[str, str]]:
    return {(command.name, sub) for command in COMMANDS for sub in command.host_exceptions}


def _every_declaration_has_a_run() -> None:
    # The table is the case's subject and not its fixture: a subcommand declared
    # answerable on either lane and given no run here would be a declaration this
    # module reports green about and never exercises.
    declared, covered = _declared(), set(_RUNS)
    ensure(declared == covered,
           f"every declared subcommand needs a run and every run a declaration; "
           f"declared and unrun: {sorted(declared - covered)}, "
           f"run and undeclared: {sorted(covered - declared)}")


def _declared_subcommands_answer_on_this_lane() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        scratch = Path(td).resolve()
        for (name, sub), argv in sorted(_RUNS.items()):
            out, err = io.StringIO(), io.StringIO()
            # Export is the only newly declared command that writes a fixed path.
            # Redirect its module's root provider, without changing the shared parser.
            if (name, sub) == ("placement", "export"):
                isolated = patch.object(_MODULES[name], "corpus_mod",
                                        SimpleNamespace(find_root=lambda: scratch))
            elif (name, sub) == ("boot-crypto", "verify"):
                fixture = scratch / "signature-fixture"
                _staged_root(fixture)
                isolated = patch.object(_MODULES[name], "env", SimpleNamespace(
                    load=lambda fixture=fixture, **_: SimpleNamespace(root=fixture)))
            elif name == "prepare" or (name, sub) == ("boot", "prepare-fixed-fixture"):
                isolated = patch.object(_MODULES[name], "corpus", SimpleNamespace(find_root=lambda: scratch))
            elif name in {"vector-bitcount", "copy-service"}:
                isolated = patch.object(_MODULES[name], "find_root", lambda: scratch)
            elif name == "holdfast-pin":
                isolated = patch.object(_MODULES[name], "find_root", lambda sub=sub: scratch / f"holdfast-pin-{sub}/FreeHold")
            elif (name, sub) == ("composer", "export-copy-install"):
                # Without an output path the exporter only reads the retained campaign.
                isolated = nullcontext()
            elif name in {"composer", "admission"}:
                (scratch / "proofs").mkdir(exist_ok=True)
                for relative in (composer.REFERENCE, admission.SOURCE):
                    shutil.copyfile(_ROOT / relative, scratch / relative)
                isolated = patch.object(_MODULES[name], "corpus",
                                        SimpleNamespace(find_root=lambda: scratch))
            else:
                isolated = nullcontext()
            try:
                with isolated, redirect_stdout(out), redirect_stderr(err):
                    # cast because `main` crosses a dynamic import and answers `Any`;
                    # the convention it is being held to is that it returns an exit code
                    code = cast("int", _MODULES[name].main([sub, *argv(scratch)]))
            except SystemExit as exc:
                if (name, sub) not in _HELP_ONLY or type(exc.code) is not int or exc.code != 0:
                    raise AssertionError(
                        f"`run.py {name} {sub}` is declared answerable on either lane and "
                        f"refused this one: {exc}") from exc
                code = 0
            said = out.getvalue() + err.getvalue()
            if (name, sub) in _HELP_ONLY:
                ensure(f"usage: run.py {name}" in said,
                       f"`run.py {name} {sub}` printed no command usage: {said!r}")
            ensure("runs inside WSL" not in said and "run inside WSL" not in said,
                   f"`run.py {name} {sub}` answered with the guest refusal: {said!r}")
            if code != 0 and (name, sub) in _READS_A_GITLINK and _ABSENT_GITLINK in said:
                continue
            if (name, sub) == ("composer", "promote"):
                ensure(code == 1 and "production promotion refused:" in said,
                       f"incomplete composition must reach its semantic refusal: {said!r}")
                continue
            if name == "admission" and sub in {"production-record", "check-production-record"}:
                ensure(code == 1, f"unchecked production must return a generation refusal: {said!r}")
                refusal = json.loads(out.getvalue())
                ensure(refusal["scope"] == admission_production.SCOPE and
                       refusal["decision"] == "refused" and refusal["production_admission"] is False and
                       refusal["members"] and all(member["decision"] == "refused"
                                                  for member in refusal["members"]),
                       "production lane handlers must bind an explicit whole-generation refusal")
                continue
            ensure(code == 0,
                   f"`run.py {name} {sub}` exited {code}: {said[-400:]!r}")


def _subcommand_help_includes_command_name() -> None:
    for name, subcommand in (("model", "asm"), ("composer", "compose"), ("testrig", "adapt")):
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                _MODULES[name].main([subcommand, "--help"])
            except SystemExit as error:
                ensure(error.code == 0, f"{name} {subcommand} --help failed")
            else:
                raise AssertionError(f"{name} {subcommand} --help did not exit after printing usage")
        expected = f"usage: run.py {name} {subcommand} "
        ensure(expected in output.getvalue(), f"missing {expected!r} in {output.getvalue()!r}")


def _dispatch_index_is_fixed() -> None:
    ensure(tuple(BY_NAME.items()) == tuple((cmd.name, cmd) for cmd in COMMANDS),
           "dispatch must index every declared name exactly once, in help order")
    command = COMMANDS[0]
    try:
        # Reassign the same value so a regression leaves subsequent cases intact.
        cast("MutableMapping[str, Command]", BY_NAME)[command.name] = command
    except TypeError:
        return
    raise AssertionError("the dispatch index accepted a write")


def _guest_routing_matches_declarations() -> None:
    for command in COMMANDS:
        for sub in sorted(command.host_exceptions):
            ensure(not command.guest_only([sub]),
                   f"`run.py {command.name} {sub}` is declared answerable here and "
                   f"must not be re-launched into the guest")
        ensure(command.guest_only([]) == (command.lane == "guest"),
               f"a bare `run.py {command.name}` hops exactly when its lane is the "
               f"guest's, and this one does not")
    ensure(next(c for c in COMMANDS if c.name == "model").guest_only(["build"]),
           "a guest subcommand outside the set still hops")


def _wsl_retry_preserves_arguments() -> None:
    spec = spec_from_file_location("vos_lane_dispatch_test", TOOLS / "run.py")
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load the dispatcher")
    runner = module_from_spec(spec)
    spec.loader.exec_module(runner)
    command = next(c for c in COMMANDS if c.name == "model")
    for arguments in ([], ["build"], ["build", "path with spaces", "", "it's literal",
                                     "$(touch unexpected); echo surprise", "line\nbreak"]):
        out, err = io.StringIO(), io.StringIO()
        with (patch.object(runner.subprocess, "run", side_effect=OSError("WSL unavailable")),
              redirect_stdout(out), redirect_stderr(err)):
            code = runner._run_in_wsl(_ROOT, command, arguments)
        marker = "run it inside WSL as: "
        ensure(code == 1 and out.getvalue() == "" and marker in err.getvalue(),
               "unreachable WSL must fail with a retry on stderr")
        retry = err.getvalue().partition(marker)[2]
        ensure(shlex.split(retry) == ["python3", "tools/run.py", command.name, *arguments],
               "the suggested shell command must preserve every argument literally")


def _readme_names_every_declaration() -> None:
    """The reader's pointer reaches the exact generated dispatch reference."""
    text = _README.read_text(encoding="utf-8")
    relative = Path(LANE_REFERENCE).relative_to("tools").as_posix()
    ensure(f"]({relative})" in text, "tools/README.md must link the generated lane reference")
    ensure((_ROOT / LANE_REFERENCE).read_text(encoding="utf-8") == lane_reference(),
           "generated command lane reference differs from its dispatch owner")


def cases() -> list[Case]:
    return [
        Case("every-declaration-has-a-run", _every_declaration_has_a_run),
        Case("declared-subcommands-answer", _declared_subcommands_answer_on_this_lane),
        Case("subcommand-help-includes-command-name", _subcommand_help_includes_command_name),
        Case("dispatch-index-is-fixed", _dispatch_index_is_fixed),
        Case("guest-routing-matches-declarations", _guest_routing_matches_declarations),
        Case("wsl-retry-preserves-arguments", _wsl_retry_preserves_arguments),
        Case("readme-names-every-declaration", _readme_names_every_declaration),
    ]
