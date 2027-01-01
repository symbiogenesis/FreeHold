# SPDX-License-Identifier: Apache-2.0
"""Single-owner metadata, inspection, document sync, and checks for the HoldFast pilot pin."""

import hashlib
import json
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, cast

from vos import copy_q25bb_client, holdfast_handoff_census
from vos.retained_evidence import read_record, record_exists

PIN_FILE: Final = "tools/holdfast-pin.json"
SCHEMA: Final = "verifiedos-holdfast-pin/1"
EVIDENCE_REL: Final = "docs/implementation/retained-evidence"
DEFAULT_REPLAY_COMPILER: Final = "/root/build/lane-q39-replan-20261203/qual-v2-1/qualified/compiler/ccomp"
REPLAY_KINDS: Final[tuple[str, ...]] = ("q25ba", "q25bb", "q35")
DEFAULT_DOCS: Final[tuple[str, ...]] = (
    "PLAN.md",
    "THIRD-PARTY.md",
    "docs/assurance/sail-memory-bindings.md",
    "docs/implementation/comparisons/resident-backend-distribution.md",
)
Q35_SOURCE_PRODUCERS: Final[tuple[str, ...]] = (
    "docs/assurance/compiler-route-contract.md",
    "docs/language/first-release.md",
    "examples/first_slice.hf",
    "tools/opam/menhir.lock",
    "tools/opam/rocq.lock",
    "tools/rocq/packet_source_correspondence.v",
    "tools/rocq/packet_span_layout.v",
    "tools/rocq/sync_core.v",
    "tools/toolchain/core_soundness.py",
    "tools/toolchain/first_slice.py",
    "tools/toolchain/menhir_fork.py",
    "tools/toolchain/packet_protected.py",
    "tools/toolchain/parser_checked.py",
)
_SHARED_FRONTEND: Final = (
    "tools/cheriasm/",
    "tools/cheriasm-pin.json",
    "tools/toolchain/cheriasm_pin.py",
    "tools/generated/dialect-table.json",
    "tools/toolchain/asm.py",
    "tools/toolchain/dialect.py",
    "tools/toolchain/c11_oracle.py",
    "tools/toolchain/cli/holdfast_parser.py",
    "tools/toolchain/elaborate",
    "tools/toolchain/import_reads.py",
    "tools/toolchain/loan_saturation.py",
    "tools/toolchain/loans.py",
    "tools/toolchain/regions.py",
    "tools/toolchain/native_runtime.py",
    "tools/toolchain/parser.py",
    "tools/toolchain/parser/",
    "tools/toolchain/sync_lowering.py",
)
Q25BA_IMPACT_PREFIXES: Final[tuple[str, ...]] = (
    *_SHARED_FRONTEND,
    "examples/first_slice.hf",
    "tools/rocq/first_slice",
    "tools/rocq/packet_",
    "tools/rocq/native_packet.v",
    "tools/toolchain/native_packet_replay.py",
    "tools/rocq/sync_core",
    "tools/toolchain/first_slice.py",
    "tools/toolchain/packet_",
    "tools/toolchain/Packet",
    "tools/toolchain/lowering_inspection.py",
    "tools/toolchain/freehold_pilot.py",
    "tools/toolchain/verifiedos_handoff.py",
    "tools/toolchain/freehold_handoff.py",
    "tools/toolchain/core_soundness.py",
)
Q25BB_IMPACT_PREFIXES: Final[tuple[str, ...]] = (
    *_SHARED_FRONTEND,
    "examples/copy_service",
    "tools/toolchain/content_mapping.py",
    "tools/toolchain/freehold_inputs.py",
    "tools/toolchain/package_cases.py",
    "tools/toolchain/packages.py",
    "tools/toolchain/native_",
    "tools/rocq/native_",
    "tools/rocq/copy_service_laws.v",
    "tools/tests/fixtures/q25bb-copy-client",
    "tools/toolchain/copy_service_trial.py",
    "tools/toolchain/cli/holdfast_copy_trial.py",
)

_HEX40_RE: Final = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_MENHIR_REV_RE: Final = re.compile(r'^SOURCE_REVISION\s*=\s*"([0-9a-f]{40})"', re.MULTILINE)
_PIN_REGION_NAMES: Final[frozenset[str]] = frozenset({
    "q25ba",
    "protected-entry",
    "q35",
    "q25bb",
    "q35-bindings",
})
_PIN_MARKER_TAG_RE: Final = re.compile(r"<!-- holdfast-pin:([a-z0-9-]+):(start|end) -->")
_PIN_REGION_RE: Final = re.compile(
    r"(?P<prefix><!-- holdfast-pin:(?P<name>[a-z0-9-]+):start -->\n)"
    r"(?P<body>.*?)"
    r"(?P<suffix>\n<!-- holdfast-pin:(?P=name):end -->)",
    re.DOTALL,
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> bytes:
    resolved = str(repo.resolve())
    return subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "--no-replace-objects",
            "-c",
            f"safe.directory={resolved}",
            "-C",
            resolved,
            *args,
        ],
        stderr=subprocess.PIPE,
        timeout=30,
    )


def sibling_repo(root: Path, name: str) -> Path:
    """Look beside the primary checkout even when replaying in a GitFanout lane."""
    primary = root.parent.parent if root.parent.name == ".worktrees" else root
    return primary.parent / name


def default_holdfast_repo(root: Path) -> Path:
    """Resolve the HoldFast checkout used by the pin commands."""
    return sibling_repo(root.resolve(), "HoldFast")


def load_pin(root: Path) -> dict[str, Any]:
    """Load and structurally validate `tools/holdfast-pin.json`."""
    path = root / PIN_FILE
    if not path.is_file():
        raise FileNotFoundError(f"missing HoldFast pin file: {path}")
    parsed = json.loads(path.read_text(encoding="utf-8"))
    _require(isinstance(parsed, dict), f"{PIN_FILE}: root must be a JSON object")
    _require(parsed.get("schema") == SCHEMA, f"{PIN_FILE}: expected schema {SCHEMA!r}")
    return cast(dict[str, Any], parsed)


def write_pin(root: Path, data: Mapping[str, Any]) -> None:
    """Write `tools/holdfast-pin.json` in canonical sorted JSON."""
    path = root / PIN_FILE
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def _extract_menhir_revision(source_bytes: bytes) -> str:
    match = _MENHIR_REV_RE.search(source_bytes.decode("utf-8"))
    if match is None:
        raise ValueError("tools/toolchain/menhir_fork.py lacks SOURCE_REVISION")
    return str(match.group(1))


def q35_source_producers(revision: str) -> set[str]:
    project = holdfast_handoff_census.handoff_project(revision)
    return {*Q35_SOURCE_PRODUCERS, f"tools/toolchain/{project}_handoff.py"}


def inspect_holdfast(
    repo: Path,
    pin_doc: Mapping[str, Any],
    target: str | None = None,
) -> dict[str, Any]:
    """Inspect a local HoldFast checkout and compare `target` against the pinned revision."""
    repo = repo.resolve(strict=True)
    _require((repo / ".git").exists(), f"not a Git checkout: {repo}")
    status = _git(repo, "status", "--porcelain").decode("utf-8").strip()
    _require(not status, f"HoldFast checkout has uncommitted changes:\n{status}")

    current = str(pin_doc["revision"])
    _require(_HEX40_RE.fullmatch(current) is not None, f"invalid current pin: {current!r}")
    target_spec = target or "HEAD"
    resolved = _git(repo, "rev-parse", "--verify", f"{target_spec}^{{commit}}").decode("utf-8").strip()
    _require(_HEX40_RE.fullmatch(resolved) is not None, f"invalid resolved revision: {resolved!r}")

    descendant = subprocess.run(
        [
            "git",
            "--no-lazy-fetch",
            "--no-replace-objects",
            "-c",
            f"safe.directory={repo}",
            "-C",
            str(repo),
            "merge-base",
            "--is-ancestor",
            current,
            resolved,
        ],
        capture_output=True,
        check=False,
        timeout=30,
    )
    is_descendant = descendant.returncode == 0
    _require(is_descendant, f"HoldFast revision {resolved} does not descend from {current}")

    reuse_sha = _sha256_bytes(_git(repo, "show", f"{resolved}:REUSE.toml"))
    licenses_tree = _git(repo, "rev-parse", f"{resolved}:LICENSES").decode("utf-8").strip()
    menhir_rev = _extract_menhir_revision(_git(repo, "show", f"{resolved}:tools/toolchain/menhir_fork.py"))

    diff_raw = _git(repo, "diff", "--name-only", "-z", "--no-renames", current, resolved)
    changed_files = sorted(name for name in diff_raw.decode("utf-8").split("\0") if name)
    commit_count = int(_git(repo, "rev-list", "--count", f"{current}..{resolved}").decode("utf-8").strip())

    q35_producers = sorted(set(changed_files) & (q35_source_producers(current) | q35_source_producers(resolved)))
    reviewed = holdfast_handoff_census.reviewed_sources(resolved)
    q25ba_touched = sorted(
        path for path in changed_files
        if path in reviewed or path.startswith(Q25BA_IMPACT_PREFIXES)
    )
    q25bb_touched = sorted(
        path for path in changed_files if path.startswith(Q25BB_IMPACT_PREFIXES)
    )
    return {
        "holdfast_repo": str(repo),
        "current_revision": current,
        "target_revision": resolved,
        "already_current": current == resolved,
        "descends_from_current": is_descendant,
        "commits_ahead": commit_count,
        "changed_files": changed_files,
        "reuse_toml_sha256": reuse_sha,
        "reuse_toml_changed": reuse_sha != pin_doc.get("reuse_toml_sha256"),
        "licenses_tree_oid": licenses_tree,
        "licenses_tree_changed": licenses_tree != pin_doc.get("licenses_tree_oid"),
        "menhir_fork_revision": menhir_rev,
        "menhir_fork_changed": menhir_rev != pin_doc.get("menhir_fork_revision"),
        "impact": {
            "q35_source_producers_changed": q35_producers,
            "q25ba_inputs_changed": q25ba_touched,
            "q25bb_inputs_changed": q25bb_touched,
        },
    }


def _validate_pin_markers(rel: str, text: str) -> list[str]:
    findings: list[str] = []
    open_name: str | None = None
    seen: set[str] = set()
    for match in _PIN_MARKER_TAG_RE.finditer(text):
        name, kind = str(match.group(1)), str(match.group(2))
        if name not in _PIN_REGION_NAMES:
            findings.append(f"{rel}: unknown holdfast-pin marker {name!r}")
            continue
        if kind == "start":
            if open_name is not None:
                findings.append(f"{rel}: nested holdfast-pin:{name}:start inside {open_name}")
            elif name in seen:
                findings.append(f"{rel}: duplicate holdfast-pin:{name} region")
            open_name = name
            seen.add(name)
        elif open_name != name:
            findings.append(f"{rel}: unmatched holdfast-pin:{name}:end")
        else:
            open_name = None
    if open_name is not None:
        findings.append(f"{rel}: unclosed holdfast-pin:{open_name}:start")
    return findings


def _load_active_replay_json(
    evidence_root: Path,
    pin_doc: Mapping[str, Any],
    kind: str,
    member: str,
    cache: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    key = (kind, member)
    if key in cache:
        return cache[key]
    replays = cast(Mapping[str, Mapping[str, Any]], pin_doc["replays"])
    entry = replays[kind]
    resolved = _check_manifest_entry(evidence_root, entry, f"replays.{kind}")
    if resolved is None:
        raise ValueError(f"{PIN_FILE}: replays.{kind} manifest missing or SHA-256 mismatch")
    manifest_path, manifest = resolved
    loaded = _load_bundle_member_json(manifest_path.parent, manifest, member)
    cache[key] = loaded
    return loaded


def _render_pin_region(
    name: str,
    *,
    evidence_root: Path,
    pin_doc: Mapping[str, Any],
    cache: dict[tuple[str, str], dict[str, Any]],
) -> str:
    revision = str(pin_doc["revision"])
    short = revision[:7]
    repo_url = str(pin_doc["repository_url"]).rstrip("/")
    replays = cast(Mapping[str, Mapping[str, Any]], pin_doc["replays"])

    if name == "q25ba":
        comp = _load_active_replay_json(evidence_root, pin_doc, "q25ba", "comparison.json", cache)
        entry = replays["q25ba"]
        prev_short = str(comp.get("previous_revision") or pin_doc["previous_revision"])[:7]
        closure_count = int(comp["source_closure_count"])
        producer_count = int(comp["local_producer_count"])
        focused = cast(Mapping[str, Any], comp["focused_test_cases"])
        hf_modules = sum(1 for key in focused if key != "verifiedos-holdfast")
        hf_cases = sum(int(val) for key, val in focused.items() if key != "verifiedos-holdfast")
        vos_cases = int(focused["verifiedos-holdfast"])
        elf_count = len(cast(Mapping[str, Any], comp["matching_elf_sha256"]))
        if comp.get("replay_mode") == "reused":
            reused = cast(Mapping[str, Any], comp["reused_from"])
            orig_short = str(reused["revision"])[:7]
            orig_sha = str(reused["sha256"])
            return (
                f"At `{short}`, Q25ba inputs match the originating full replay at `{orig_short}` "
                f"(manifest SHA256 `{orig_sha}`) across all HoldFast source, Rocq, parser, and "
                f"FreeHold tool and reader identities. Local FreeHold HoldFast tests pass "
                f"({vos_cases} case(s)), carrying forward the {closure_count}-path Q25ar closure, "
                f"25 refusal controls, {hf_cases} focused HoldFast cases across {hf_modules} modules, "
                f"and {elf_count} development ELFs without re-running unchanged HoldFast builds. "
                f"[Packet-validator development replay at `{short}`]({EVIDENCE_REL}/{entry['path']}), "
                f"SHA256 `{entry['sha256']}`."
            )
        rel_cases = comp.get("release_closure_cases")
        rel_clause = (
            f"all {int(rel_cases)} release-closure cases pass"
            if isinstance(rel_cases, int)
            else "all release-closure cases pass"
        )
        portable = comp.get("portable_handoff_verification")
        if isinstance(portable, dict):
            replayed_str = str(bool(portable.get("proof_replayed"))).lower()
            portable_clause = (
                f", alongside portable handoff bundle export and verification (`proof_replayed: {replayed_str}`)"
            )
        else:
            portable_clause = ""
        call_count = int(comp["matched_base_target_calls"]) + int(comp["matched_perturbed_target_calls"])
        gallina_clause = (
            "generated Gallina,"
            if comp.get("gallina_unchanged") is True
            else f"with updated Gallina (`{str(comp['gallina_sha256'])[:12]}`),"
        )
        exports = int(comp["first_slice_proof_exports"])
        classifier_count = len(cast(Mapping[str, Any], comp["source_classifier"])["theorems"])
        layout_count = len(cast(list[Any], comp["layout_and_guard_theorems"]))
        axioms = cast(list[Any], comp["solver_trusted_axioms"])
        axiom_clause = "no axioms" if not axioms else f"{len(axioms)} axiom(s)"
        p1 = (
            f"At `{short}`, Q25ar binds {closure_count} committed paths and {producer_count} producer entries. "
            "Verification rechecks the first-slice, classifier and layout proof inventories. "
            "All 25 controls with recomputed manifest digests refuse, including omissions and substitutions "
            "in the proof audits and deployed-claim inventory. "
            f"All {hf_cases} focused HoldFast cases across the {hf_modules} packet-pilot modules pass with zero failures, "
            f"{rel_clause}, and all {vos_cases} FreeHold HoldFast cases pass{portable_clause}. "
            f"[Packet-validator development replay at `{short}`]({EVIDENCE_REL}/{entry['path']}), "
            f"SHA256 `{entry['sha256']}`."
        )
        parser_changes = comp.get("generated_parser_changes", {})
        executable = comp.get("parser_executable_sha256")
        rebuilt = isinstance(executable, dict) and executable["baseline"] != executable["current"]
        parser_match = "generated lexer and parser sources, " if rebuilt else "parser outputs, "
        if "parser.mli" in parser_changes:
            parser_match = ""
        elif set(parser_changes) == {"lexer.ml"}:
            parser_match = "generated parser and token interface, "
        elif parser_changes:
            parser_match = "parser interface, " if "lexer.ml" in parser_changes else "lexer and parser interface, "
        p2 = (
            f"The compiler-backed Q25ba replay matches `{prev_short}` on all {elf_count} development ELFs, "
            f"{call_count} call observations, normalized Sail traces, {gallina_clause} "
            f"{parser_match}"
            "lowered C, Clight and assembly. Proof statements and assumption readings match. "
            f"The replay checks {exports} first-slice exports without solver-trusted obligations, "
            f"and {classifier_count} classifier theorems and {layout_count} layout and guard theorems with {axiom_clause}."
        )
        if "parser.mli" in parser_changes:
            p2 += " The reviewed grammar changes affect the generated lexer, parser and token interface."
        elif set(parser_changes) == {"lexer.ml"}:
            p2 += " The reviewed lexer changes how it recognizes contextual syntax."
        elif "lexer.ml" in parser_changes:
            p2 += " The reviewed diagnostics change the generated lexer and parser implementations."
        elif parser_changes:
            p2 += " The reviewed grammar changes affect only the generated parser implementation."
        if set(comp.get("codegen_changes", {})) == {"lowered_c_sha256"}:
            p2 = p2.replace("lowered C, Clight and assembly.", "Clight and assembly. "
                            "The FreeHold profile name changes a comment in the lowered C.")
        elif comp.get("codegen_changes"):
            p2 = (
                f"The compiler-backed Q25ba replay matches `{prev_short}` on all {elf_count} development ELFs, "
                f"{call_count} call observations, normalized Sail traces, Clight and assembly. "
                "The reviewed syntax transition changes the authored source, generated parser, and provenance in "
                "the lowered C and generated Gallina. Proof audit names move with their source byte offsets. "
                f"The replay checks {exports} first-slice exports without solver-trusted obligations, "
                f"and {classifier_count} classifier theorems and {layout_count} layout and guard theorems with "
                f"{axiom_clause}. The comparison records the changed hashes."
            )
        if rebuilt:
            p2 += " The parser executable changed."
        if comp.get("compiler_change"):
            p2 += " The replay uses the locally qualified Q39 compiler."
        if comp.get("assumption_log_changes"):
            p2 = p2.replace(
                "Proof statements and assumption readings match.",
                "The comparison records the reviewed additional theorem and assumption-log evidence.",
            )
        audits = comp.get("readiness_audits")
        if isinstance(audits, Mapping):
            entry_info = cast(Mapping[str, Any], audits.get("Q25ap_entry_audit", {}))
            src_info = cast(Mapping[str, Any], audits.get("Q25at_source_core", {}))
            smt_info = cast(Mapping[str, Any], audits.get("Q25fe_smt_trial", {}))
            if entry_info and src_info and smt_info:
                src_theorems = int(src_info["core_theorems"]) + int(src_info["binding_theorems"])
                src_theorems += int(src_info.get("predicate_syntax_theorems", 0))
                src_theorems += int(src_info.get("destination_write_syntax_theorems", 0))
                src_theorems += int(src_info.get("return_syntax_theorems", 0))
                src_theorems += int(src_info.get("helper_syntax_theorems", 0))
                src_theorems += int(src_info.get("validator_body_syntax_theorems", 0))
                src_theorems += int(src_info.get("declaration_syntax_theorems", 0))
                src_theorems += int(src_info.get("contract_syntax_theorems", 0))
                src_theorems += int(src_info.get("package_theorems", 0)) + int(src_info.get("outcome_theorems", 0))
                src_theorems += int(src_info.get("guard_site_theorems", 0)) + int(src_info.get("reconstruction_theorems", 0))
                p2 += (
                    f" Additional readiness audits check the {int(entry_info['cases'])}-case protected-entry exclusion "
                    f"matrix and cold-branch scalar-profile refusal ({int(entry_info['theorems'])} zero-axiom "
                    f"`PacketEntryExclusion` theorems), Q25at authored packet source-core binding ({src_theorems} "
                    f"zero-axiom theorems), and the Q25fe reflective SMT trial ({int(smt_info['discharged_in_fragment'])} "
                    "in-fragment obligations with zero axioms and search-off replay), with `production_admission: false`."
                )
            if clight := audits.get("packet_clight"):
                p2 += (
                    f" The Q39 replay matches {clight['matched_instructions']} typed operations to instructions and "
                    f"checks {clight['temporaries']} temporary producers for {clight['sites']} addition sites. "
                    f"The {clight['theorems']} Clight theorems use {clight['assumptions']} distinct assumptions."
                )
                if representation := clight.get("representation"):
                    p2 += (
                        f" The private observer matches {representation['nodes']} Clight records for "
                        f"{representation['operands']} operands and rejects {representation['refusals']} altered observations. "
                        f"The {representation['memory_theorems']} CompCert memory theorems use the same assumptions. "
                        "Shifting the stores by one byte breaks the proof."
                    )
                if read := clight.get("read"):
                    p2 += (
                        f" The checksum call replay checks {read['nodes']} observer records and "
                        f"{read['theorems']} theorems. The Clight call returns the selected byte under "
                        "explicit external operation laws. Changing the result temporary breaks the proof."
                    )
                if (caller := clight.get("caller")) and (loop := clight.get("loop")):
                    p2 += (
                        f" The caller replay checks {caller['linkage_theorems']} linkage and "
                        f"{caller['theorems']} caller theorems. The {loop['theorems']} loop theorems cover "
                        f"the complete checksum under external operation laws for "
                        f"{caller['operations'] + loop['additional_moves']} typed operations."
                    )
                    if decision := clight.get("decision"):
                        operations = caller["operations"] + loop["additional_moves"] + decision["additional_moves"]
                        p2 += (
                            f" The {decision['theorems']} decision theorems connect the validator's checksum "
                            "comparison to the source rejection condition given the inputs after the guards. "
                            "On rejection the first eight destination bytes are zero at block entry, "
                            "the suffix and packet bytes are preserved and the caller regains write access. "
                        )
                        if header := clight.get("header"):
                            operations += header["additional_moves"]
                            p2 += (
                                f"The {header['theorems']} header theorems cover the four ordered reads "
                                "after the scrub and the unsigned length conversion. Substituting the flags "
                                "index for the checksum index breaks the proof. "
                            )
                        if "rejections" in clight:
                            units = [clight[name] for name in ("guards", "disjoint", "fill", "rejections")]
                            operations += sum(unit["additional_operations"] for unit in units)
                            p2 += (
                                f"The {sum(unit['theorems'] for unit in units)} framing, guard, scrub and rejection "
                                "theorems follow all four errors through result writes and return. "
                            )
                            if "publication" in clight:
                                success = [clight[name] for name in ("writer", "copy", "publication")]
                                operations += sum(unit["additional_operations"] for unit in success)
                                p2 += (
                                    f"The {sum(unit['theorems'] for unit in success)} success-path theorems cover "
                                    "the header and payload copies, temporary descriptor release, view publication "
                                    "and successful return."
                                )
                                if instance := clight.get("instance"):
                                    _require(instance["discharged"] == operations, "Clight instance coverage differs")
                                    p2 += (
                                        f" The specialized Clight instance discharges all {operations} typed operations "
                                        "for the observed program. The installed compiler and machine still need "
                                        "correspondence evidence."
                                    )
                                else:
                                    p2 += f" External laws for {operations} typed operations remain open."
                            else:
                                p2 += f"External laws for {operations} typed operations and the success exit remain open."
                            if coverage := clight.get("operation_coverage"):
                                _require(coverage["assumed"] == operations,
                                         "Clight operation inventory differs from fragments")
                                p2 += (
                                    f" Of these, {coverage['silent_preserving']} must preserve memory and "
                                    f"{coverage['silent_stores']} must perform the specified stores. "
                                    f"The inventory excludes {coverage['outside_fragment']} other sites."
                                )
                        else:
                            p2 += (
                                f"External laws for {operations} typed operations, execution of the guards and "
                                "both exit paths remain open."
                            )
            if clients := audits.get("development_clients"):
                staging = clients["staging"]
                p2 += (
                    f" The indexed staging client matches the host oracle on {staging['cases']} cases. "
                    f"The observer detects all {len(staging['killed'])} compiled defects."
                )
                if surface := staging.get("surface"):
                    p2 += (
                        f" The native parser locates {surface['bindings']} loop bindings and "
                        f"{surface['controls']} conditions and exits in the same staging source."
                    )
                p2 += f" HoldFast replays {len(clients['pools']['histories'])} elastic pool histories with Rocq."
            if lowering := audits.get("packet_lowering"):
                p2 += (
                    f" The full synchronous lowering maps {lowering['guarded_additions']} guarded additions "
                    "to the corresponding operations in generated C."
                )
            if "checksum_sites" in src_info:
                sites = int(src_info["checksum_sites"])
                refusals = int(src_info["source_core_refusals"])
                p2 += (
                    f" The source-core report binds {sites} authored checksum sites and records {refusals} refusals."
                )
                if "checksum_program" in src_info:
                    p2 += (
                        " The core computes the checksum from packet bytes and proves the guarded payload reads "
                        "stay within the packet extent."
                    )
                else:
                    p2 += " The core still represents the checksum outcome as a Boolean."
            if "destination_writes" in src_info:
                writes = int(src_info["destination_writes"])
                p2 += f" The report also binds the exact authored bytes and projected sites of {writes} destination writes."
            if "returns" in src_info:
                returns = int(src_info["returns"])
                p2 += f" The kernel-checked return syntax binds the exact authored bytes and projected paths of all {returns} exits."
            if "helper_bodies" in src_info:
                bodies = int(src_info["helper_bodies"])
                calls = int(src_info["helper_calls"])
                p2 += f" The helper parser equation binds {bodies} authored bodies and {calls} call statements."
            if "declarations" in src_info:
                declarations = int(src_info["declarations"])
                p2 += f" The reviewed parser equations bind the complete validator body and {declarations} declarations."
            if "contract_blocks" in src_info:
                contracts = int(src_info["contract_blocks"])
                p2 += (
                    f" The contract proof reads {contracts} complete signature-to-body intervals and derives "
                    "the helper preconditions from the entry permissions and successful framing and length checks."
                )
            if "file_declarations" in src_info:
                p2 += (
                    f" The file proof covers all {int(src_info['file_declarations'])} declarations and the bytes between them."
                    " The bounded proof relates the outcome definitions to all five exits and checks caller restoration."
                )
            if "destination_frame_theorems" in src_info:
                count = len(cast(list[str], src_info["destination_frame_theorems"]))
                p2 += (
                    f" The abstract classifier adds {count} frame laws for destination metadata and the original suffix."
                )
        return f"{p1}\n\n{p2}"

    if name == "protected-entry":
        project = holdfast_handoff_census.handoff_project(revision)
        comp = _load_active_replay_json(evidence_root, pin_doc, "q25ba", "comparison.json", cache)
        prev_short = str(comp.get("previous_revision") or pin_doc["previous_revision"])[:7]
        protected_count = len(cast(Mapping[str, Any], comp["matching_protected_entry_fields"]))
        if comp.get("replay_mode") == "reused":
            reused = cast(Mapping[str, Any], comp["reused_from"])
            orig_short = str(reused["revision"])[:7]
            return (
                f"At `{short}`, the protected component lowering, assembly, {protected_count} development ELFs, "
                f"and normalized Sail traces are unchanged from the verified full replay at `{orig_short}`. "
                "The [FreeHold reader](tools/vos/holdfast_packet_entry.py) identity matches and FreeHold "
                "HoldFast tests pass; composition still owes the installed import sentry, IDL and caller "
                "derivation, raw-entry exclusion and exact-image admission. "
                f"[Handoff replay procedure]({repo_url}/blob/{revision}/tools/README.md#{project}-packet-pilot-replay)."
            )
        history = comp.get("readiness_audits", {}).get("protected_history")
        histories = (
            f"The [protected history reader](tools/vos/holdfast_packet_history.py#verify) checks {history['cases']} "
            f"separate cases across all exits, with {history['retired']:,} retired instructions and "
            f"{history['theorems']} theorems with no axioms. "
        ) if history else ""
        if history and "frame_bound_bytes" in history:
            histories += (
                f"The [linked execution reader](tools/vos/holdfast_packet_execution.py#Linked) checks "
                f"{history['indirect_accesses']:,} indirect accesses. The observed peak including the caller is "
                f"{history['observed_peak_frame_bytes']} bytes against a {history['frame_bound_bytes']}-byte bound. "
            )
        if history and (roundtrip := history.get("roundtrip")):
            histories += (
                f"The caller checks cover startup and resumption for {roundtrip['validated']} validator calls "
                f"and {roundtrip['refused']} guard refusal{'s' if roundtrip['refused'] != 1 else ''}. "
            )
        if history and holdfast_handoff_census.requires_packet_owner(revision):
            histories += (
                "FreeHold checks the packed descriptor and return proofs against each call. The "
                "[reader and owner replay](tools/vos/holdfast_packet_loans.py#exercise) checks payload bounds, "
                "register erasure and the owner's first permitted write after the last reader closes. "
            )
        if history and (guard := history.get("guard_replay")):
            histories += (
                f"FreeHold also replays the guard on {guard['calls']} recorded calls and "
                f"{guard['refusals']} synthetic refusals. The longest path takes {guard['peak_steps']} steps "
                f"against a bound of {guard['step_bound']}. "
            )
        if history and holdfast_handoff_census.requires_packet_storage(revision):
            entry = _load_active_replay_json(evidence_root, pin_doc, "q25ba", "packet-entry-audit.json", cache)
            matrix = entry["guard_branches"]
            cases = matrix["cases"]
            retired = sum(sum(case["retirements_by_word"]) for case in cases.values())
            histories += (
                f"The [branch reader](tools/vos/holdfast_guard_branches.py#verify) reconstructs "
                f"{len(cases)} Sail refusals, covering {retired:,} retirements and "
                f"{len(matrix['theorems'])} theorem references. Each refusal precedes the first metadata read. "
            )
        return (
            f"The `{short}` handoff reconstructs the protected component from the checked lowering, "
            f"reassembles all {protected_count} development ELFs and replays their Sail traces. "
            f"Protected assembly, ELFs and normalized traces match `{prev_short}`. "
            "The [FreeHold reader](tools/vos/holdfast_packet_entry.py) independently uses the verified report digest "
            "and producer revision to check the retired instructions and complete guard path. "
            "The 32-byte descriptor takes the bound refusal before any guard memory event. "
            "Legal short and overlapping spans with 40-byte descriptors reach the validator and freshly write `FramingShort`. "
            f"{histories}The harness uses a trusted caller and shared PCC. The composition still owes the installed import sentry, "
            "IDL and caller derivation, raw-entry exclusion and exact-image admission. "
            f"[Handoff replay procedure]({repo_url}/blob/{revision}/tools/README.md#{project}-packet-pilot-replay)."
        )

    if name == "q35":
        report = _load_active_replay_json(evidence_root, pin_doc, "q35", "report.json", cache)
        contracts = len(cast(Mapping[str, Any], report["holdfast"]["producer_contracts"]))
        closed_decls = int(report["retained_caller_replay"]["historical_closed_declarations"])
        fp_axioms = len(cast(list[Any], report["retained_caller_replay"]["historical_recursive_kernel_axioms"]))
        focused_total = sum(
            int(val["cases"]) for val in cast(Mapping[str, Mapping[str, Any]], report["focused_tests"]).values()
        )
        inputs_clause = ", the frozen emitter and private caller inputs, and both emulator toolchain identities. "
        if report.get("emulator_pair_model_inputs"):
            inputs_clause = (
                " and records a passing emitter preflight for the model at replay. The paired emulator identities and private caller inputs "
                "still bind the historical model sources. "
            )
        return (
            f"At `{short}`, the native Q35 handoff matches the {contracts} producer contracts' Owner, Start and Check clauses"
            f"{inputs_clause}"
            f"Those identities carry forward the development audit of {closed_decls:,} closed declarations and both recursive "
            f"kernel contexts with {fp_axioms} classified floating-point axioms. "
            f"Both substitution controls refuse and all {focused_total} focused emitter and tag-outcome checks pass. "
            "[Canonical caller replay and remaining acceptance](docs/assurance/sail-memory-bindings.md#bound-and-remaining-acceptance) · "
            "[Frozen emitter comparison](docs/assurance/sail-rocq-emission.md#canonical-main-frozen-comparison)."
        )

    if name == "q25bb":
        comp = _load_active_replay_json(evidence_root, pin_doc, "q25bb", "comparison.json", cache)
        entry = replays["q25bb"]
        prev_short = str(comp.get("previous_holdfast_revision") or pin_doc["previous_revision"])[:7]
        prepared = int(comp["prepared_outputs_matched"])
        elfs = int(comp["matching_target_elfs_and_normalized_traces"])
        exits = int(comp["matching_native_exit_comparisons"])
        fixed = cast(Mapping[str, Any], comp["fixed_development_join"])
        rx_bytes = int(fixed["service_rx_bytes"])
        abi_count = len(cast(Mapping[str, Any], fixed["public_abi_offsets"]))
        qual = cast(Mapping[str, Any], comp["holdfast_local_qualification"])
        laws = int(qual["theorems"])
        claims = int(comp["holdfast_package_cases"]["checked_claims"])
        if comp.get("replay_mode") == "reused":
            reused = cast(Mapping[str, Any], comp["reused_from"])
            orig_short = str(reused["revision"])[:7]
            orig_sha = str(reused["sha256"])
            return (
                f"At `{short}`, Q25bb inputs match the originating full replay at `{orig_short}` "
                f"(manifest SHA256 `{orig_sha}`) across copy-service sources, accounting thresholds, "
                f"client closure, {prepared} prepared outputs, and FreeHold tool identities. "
                f"Local FreeHold copy-service and envelope tests pass, carrying forward all {elfs} ELFs, "
                f"{exits} native-to-target exits, {rx_bytes:,} RX bytes, {abi_count} public ABI offsets, "
                f"{laws} copy-service laws, and {claims} package claims. "
                f"[Copy-service development replay at `{short}`]({EVIDENCE_REL}/{entry['path']}), "
                f"SHA256 `{entry['sha256']}`."
            )
        rev_replay = qual.get("revised_adapter_target_replay")
        rev_clause = ""
        if isinstance(rev_replay, dict) and rev_replay.get("compcert_replayed") is True:
            fp_controls = len(cast(list[Any], rev_replay.get("footprint_fault_controls", [])))
            rev_clause = (
                " The revised purecap adapter footprint check passes CompCert 3.17 replay "
                f"and catches all {fp_controls} footprint fault controls."
            )
        syntax_clause = ""
        if qual.get("source_example_changes") and holdfast_handoff_census.requires_packet_schedule(revision):
            syntax_clause = " The source proof adds postconditions for `RingOccupancy` and `InitGeneration`."
        elif qual.get("source_example_changes") and holdfast_handoff_census.handoff_project(revision) == "freehold":
            syntax_clause = " The replay binds the renamed FreeHold example and regenerated copy-service Gallina."
        elif qual.get("source_example_changes"):
            syntax_clause = " The replay binds the canonical effect syntax and regenerated copy-service Gallina."
        if observations := comp["holdfast_package_cases"].get("required_observations"):
            syntax_clause += f" Each native build records all {len(observations)} required observations exactly once."
        if qual.get("reviewed_adapter_changes"):
            syntax_clause += (
                " The reviewed extent-disjointness lowering changes the adapted C and assembly; "
                "the frozen service and caller observations and independent footprint controls still match."
            )
        return (
            f"At `{short}`, Q25bb reproduces the {prepared} frozen `498127d6` preparation outputs and passes strict C17 syntax. "
            f"All {elfs} ELFs, normalized Sail traces and {exits} native-to-target exits match `{prev_short}`. "
            f"The service matches both fixed placements at {rx_bytes:,} RX bytes and {abi_count} public ABI offsets. "
            f"The local trial replays all {laws} copy-service laws and {claims} package claims with zero assumptions. "
            "The same AArch64 caller object replays at both provider layouts. "
            f"Independently regenerated locks match their receipts, and the old lock refuses the reordered provider."
            f"{rev_clause}{syntax_clause} "
            f"[Copy-service development replay at `{short}`]({EVIDENCE_REL}/{entry['path']}), "
            f"SHA256 `{entry['sha256']}`."
        )

    if name == "q35-bindings":
        report = _load_active_replay_json(evidence_root, pin_doc, "q35", "report.json", cache)
        entry = replays["q35"]
        prev_short = str(report["holdfast"].get("previous_revision") or pin_doc["previous_revision"])[:7]
        contracts = len(cast(Mapping[str, Any], report["holdfast"]["producer_contracts"]))
        changed_producers = cast(list[str], report["holdfast"].get("changed_producer_files", []))
        if changed_producers:
            names = ", ".join(f"`{Path(path).name}`" for path in changed_producers)
            producer_clause = f"while recording updates in {len(changed_producers)} producer boundary file(s) ({names})"
        else:
            producer_clause = "with all producer boundary files unchanged"
        closed_decls = int(report["retained_caller_replay"]["historical_closed_declarations"])
        fp_axioms = len(cast(list[Any], report["retained_caller_replay"]["historical_recursive_kernel_axioms"]))
        focused_total = sum(
            int(val["cases"]) for val in cast(Mapping[str, Mapping[str, Any]], report["focused_tests"]).values()
        )
        inputs_clause = "It rechecks the frozen model inputs, both emulator toolchain identities and the private caller inputs, "
        if report.get("emulator_pair_model_inputs"):
            inputs_clause = (
                "The model at replay passed the emitter preflight. The handoff rechecks both historical emulator "
                "toolchain identities and the historical private caller inputs, "
            )
        return (
            f"The native handoff at `{short}` matches the {contracts} HoldFast producer contracts' "
            f"Owner, Start and Check clauses against `{prev_short}` {producer_clause}. "
            f"{inputs_clause}"
            "including canonical and support modules, locked Rocq binaries, stdpp and proof readers. "
            f"The matching inputs support reuse of the `db9179c` audit of {closed_decls:,} closed declarations "
            f"and both recursive kernel contexts, each with {fp_axioms} classified floating-point axioms. "
            f"All {focused_total} focused emitter and tag-outcome cases pass. "
            "Both the stale-pin and substituted-machine-term controls refuse.\n"
            f"[Native Q35 handoff at {short}](../implementation/retained-evidence/{entry['path']}),\n"
            f"SHA256 `{entry['sha256']}`."
        )

    raise ValueError(f"unknown holdfast-pin region: {name!r}")


def _document_urls(repo_url: str) -> re.Pattern[str]:
    """Read the entire revision segment, including unexpected suffixes."""
    return re.compile(rf"({re.escape(repo_url.rstrip('/'))}/(?:blob|tree)/)([^/\s#?)>\]`]*)")


def _sync_document_text(
    rel: str,
    text: str,
    *,
    repo_url: str,
    revision: str,
    evidence_root: Path | None = None,
    pin_doc: Mapping[str, Any] | None = None,
    cache: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> str:
    short = revision[:7]
    escaped_url = re.escape(repo_url)

    def replace(match: re.Match[str]) -> str:
        url = match.group()
        prefix, _, ref = url.rpartition("/")
        return f"{prefix}/{revision}" if ref == "main" or _HEX40_RE.fullmatch(ref) else url

    updated = _document_urls(repo_url).sub(replace, text)
    if rel == "PLAN.md":
        updated = re.sub(
            r"at revision `[0-9a-f]{40}` as the first HoldFast consumer",
            f"at revision `{revision}` as the first HoldFast consumer",
            updated,
        )
    if rel == "docs/implementation/comparisons/resident-backend-distribution.md":
        updated = re.sub(
            rf"revision \[`[0-9a-f]{{7,40}}`\]\({escaped_url}/tree/[0-9a-f]{{40}}\)",
            f"revision [`{short}`]({repo_url}/tree/{revision})",
            updated,
        )
    if (
        evidence_root is not None
        and pin_doc is not None
        and revision == str(pin_doc.get("revision"))
        and _PIN_MARKER_TAG_RE.search(updated) is not None
    ):
        marker_errors = _validate_pin_markers(rel, updated)
        if marker_errors:
            raise ValueError("; ".join(marker_errors))
        shared_cache = cache if cache is not None else {}

        def _replace(match: re.Match[str]) -> str:
            rendered = _render_pin_region(
                match.group("name"),
                evidence_root=evidence_root,
                pin_doc=pin_doc,
                cache=shared_cache,
            )
            return f"{match.group('prefix')}{rendered}{match.group('suffix')}"

        updated = _PIN_REGION_RE.sub(_replace, updated)
    return updated


def sync_documents(
    root: Path,
    pin_doc: Mapping[str, Any],
    *,
    revision: str | None = None,
    dry_run: bool = False,
) -> dict[str, list[str]]:
    """Sync pinned HoldFast URLs, pin lines, and generated pin regions across all `pinned_documents`."""
    target_rev = revision or str(pin_doc["revision"])
    _require(_HEX40_RE.fullmatch(target_rev) is not None, f"invalid target revision: {target_rev!r}")
    repo_url = str(pin_doc["repository_url"]).rstrip("/")
    docs = pin_doc.get("pinned_documents")
    _require(isinstance(docs, list) and bool(docs), "pinned_documents must be a non-empty list")
    evidence_root = root / EVIDENCE_REL
    cache: dict[tuple[str, str], dict[str, Any]] = {}

    changed: list[str] = []
    unchanged: list[str] = []
    for rel in cast(list[str], docs):
        path = root / rel
        if not path.is_file():
            raise FileNotFoundError(f"missing pinned document: {rel}")
        original = path.read_text(encoding="utf-8")
        updated = _sync_document_text(
            rel,
            original,
            repo_url=repo_url,
            revision=target_rev,
            evidence_root=evidence_root,
            pin_doc=pin_doc,
            cache=cache,
        )
        if updated != original:
            changed.append(rel)
            if not dry_run:
                path.write_text(updated, encoding="utf-8", newline="\n")
        else:
            unchanged.append(rel)
    return {"changed": changed, "unchanged": unchanged}


def _check_manifest_entry(
    evidence_root: Path,
    entry: Mapping[str, Any],
    label: str,
) -> tuple[Path, dict[str, Any]] | None:
    rel = entry.get("path")
    sha = entry.get("sha256")
    if not isinstance(rel, str) or not rel.endswith("/manifest.json"):
        return None
    if not isinstance(sha, str) or _HEX64_RE.fullmatch(sha) is None:
        return None
    manifest_path = (evidence_root / rel).resolve()
    if not manifest_path.is_relative_to(evidence_root.resolve()) or not manifest_path.is_file():
        return None
    raw = manifest_path.read_bytes()
    if _sha256_bytes(raw) != sha:
        return None
    # Keep text-mode newline handling for JSON diagnostics.
    manifest = json.loads(raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"))
    _require(isinstance(manifest, dict) and isinstance(manifest.get("files"), dict),
             f"{label}: malformed manifest.json at {rel}")
    return manifest_path, cast(dict[str, Any], manifest)


def _load_bundle_member_json(
    bundle_dir: Path,
    manifest: Mapping[str, Any],
    member_name: str,
) -> dict[str, Any]:
    files = cast(Mapping[str, Any], manifest["files"])
    if member_name not in files:
        raise ValueError(f"{bundle_dir.name}: missing manifest entry {member_name}")
    entry = cast(Mapping[str, Any], files[member_name])
    member_path = bundle_dir / str(entry.get("path", member_name))
    if not record_exists(member_path):
        raise FileNotFoundError(f"{bundle_dir.name}: missing member file {member_name}")
    raw = read_record(member_path)
    expected_sha = entry.get("sha256")
    expected_bytes = entry.get("bytes")
    if _sha256_bytes(raw) != expected_sha or len(raw) != expected_bytes:
        raise ValueError(f"{bundle_dir.name}: member {member_name} digest or byte count mismatch")
    loaded = json.loads(raw.decode("utf-8"))
    _require(isinstance(loaded, dict), f"{bundle_dir.name}: {member_name} must be a JSON object")
    return cast(dict[str, Any], loaded)


def _check_reused_from(
    evidence_root: Path,
    bundle_dir: Path,
    comparison: Mapping[str, Any],
    rev_key: str,
) -> list[str]:
    if comparison.get("replay_mode") != "reused":
        return []
    reused_from = comparison.get("reused_from")
    if not isinstance(reused_from, dict):
        return [f"{bundle_dir.name}: comparison.json replay_mode='reused' requires reused_from object"]
    orig_rev = reused_from.get("revision")
    if not isinstance(orig_rev, str) or _HEX40_RE.fullmatch(orig_rev) is None:
        return [f"{bundle_dir.name}: reused_from.revision must be a 40-hex SHA, got {orig_rev!r}"]
    resolved = _check_manifest_entry(evidence_root, reused_from, f"{bundle_dir.name}.reused_from")
    if resolved is None:
        return [
            f"{bundle_dir.name}: reused_from manifest missing or SHA-256 mismatch: "
            f"{reused_from.get('path')!r}"
        ]
    orig_manifest_path, orig_manifest = resolved
    orig_comp = _load_bundle_member_json(orig_manifest_path.parent, orig_manifest, "comparison.json")
    findings: list[str] = []
    if orig_comp.get("replay_mode") == "reused":
        findings.append(f"{bundle_dir.name}: reused_from must reference a full replay, not another reused bundle")
    if orig_comp.get(rev_key) != orig_rev:
        findings.append(
            f"{bundle_dir.name}: reused_from comparison.json {rev_key} "
            f"({orig_comp.get(rev_key)!r}) != {orig_rev!r}"
        )
    return findings


def route_replays(root: Path, pin_doc: Mapping[str, Any]) -> dict[str, Any] | None:
    """Read the selected supplementary development receipts, including a stale selection."""
    route = pin_doc.get("route_replays")
    if route is None:
        return None
    kinds = ("packet_package", "native_ir", "native_execution")
    _require(isinstance(route, dict) and set(route) == {"revision", *kinds},
             "route_replays must select one revision and packet-package, native-IR and native execution receipts")
    revision = route.get("revision")
    _require(isinstance(revision, str) and _HEX40_RE.fullmatch(revision) is not None,
             "route_replays.revision must be a 40-hex SHA")
    for kind in kinds:
        entry = route.get(kind)
        _require(isinstance(entry, dict) and set(entry) == {"path", "sha256"},
                 f"route_replays.{kind} must bind exactly a path and manifest SHA-256")
        _require(_check_manifest_entry(root / EVIDENCE_REL, entry, f"route_replays.{kind}") is not None,
                 f"route_replays.{kind} manifest missing or SHA-256 mismatch")
    return route


def check_pin(root: Path) -> list[str]:
    """Validate `tools/holdfast-pin.json`, its retained bundles, and all pinned documents."""
    findings: list[str] = []
    try:
        pin_doc = load_pin(root)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        return [str(error)]

    for field in ("revision", "previous_revision", "licenses_tree_oid", "menhir_fork_revision"):
        value = pin_doc.get(field)
        if not isinstance(value, str) or _HEX40_RE.fullmatch(value) is None:
            findings.append(f"{PIN_FILE}: {field} must be a 40-hex SHA, got {value!r}")

    reuse_sha = pin_doc.get("reuse_toml_sha256")
    if not isinstance(reuse_sha, str) or _HEX64_RE.fullmatch(reuse_sha) is None:
        findings.append(f"{PIN_FILE}: reuse_toml_sha256 must be a 64-hex SHA-256, got {reuse_sha!r}")

    repo_url = pin_doc.get("repository_url")
    if not isinstance(repo_url, str) or not repo_url.startswith("https://"):
        findings.append(f"{PIN_FILE}: repository_url must be an HTTPS URL, got {repo_url!r}")
        repo_url = ""

    docs = pin_doc.get("pinned_documents")
    if not isinstance(docs, list) or not docs or not all(isinstance(item, str) for item in docs):
        findings.append(f"{PIN_FILE}: pinned_documents must be a non-empty list of paths")
        docs = []

    revision = str(pin_doc.get("revision", ""))
    evidence_root = root / EVIDENCE_REL

    replays = pin_doc.get("replays")
    bundles_ok = True
    if not isinstance(replays, dict) or set(replays) != set(REPLAY_KINDS):
        findings.append(f"{PIN_FILE}: replays must define exact keys {list(REPLAY_KINDS)}")
        replays = {}
        bundles_ok = False

    for kind in REPLAY_KINDS:
        raw_entry = replays.get(kind)
        if not isinstance(raw_entry, dict):
            findings.append(f"{PIN_FILE}: replays.{kind} must be an object")
            bundles_ok = False
            continue
        try:
            resolved = _check_manifest_entry(evidence_root, raw_entry, f"replays.{kind}")
            if resolved is None:
                findings.append(
                    f"{PIN_FILE}: replays.{kind} manifest missing or SHA-256 mismatch: {raw_entry.get('path')!r}"
                )
                bundles_ok = False
                continue
            manifest_path, manifest = resolved
            bundle_dir = manifest_path.parent
            if kind == "q25ba":
                comparison = _load_bundle_member_json(bundle_dir, manifest, "comparison.json")
                if comparison.get("producer_revision") != revision:
                    findings.append(
                        f"{bundle_dir.name}: comparison.json producer_revision "
                        f"({comparison.get('producer_revision')!r}) != {revision!r}"
                    )
                findings.extend(
                    f"{bundle_dir.name}: comparison.json sets {flag}=True"
                    for flag in ("artifact_accepted", "production_admission", "full_machine_refinement_closed")
                    if comparison.get(flag) is True
                )
                findings.extend(_check_reused_from(evidence_root, bundle_dir, comparison, "producer_revision"))
                if "handoff-verify.json" in manifest["files"]:
                    verify = _load_bundle_member_json(bundle_dir, manifest, "handoff-verify.json")
                    if verify.get("git_revision") != revision:
                        findings.append(
                            f"{bundle_dir.name}: handoff-verify.json git_revision != {revision!r}"
                        )
                    findings.extend(
                        f"{bundle_dir.name}: handoff-verify.json {flag} must be False"
                        for flag in ("artifact_accepted", "production_admission", "full_machine_refinement_closed")
                        if verify.get(flag) is not False
                    )
            elif kind == "q25bb":
                comparison = _load_bundle_member_json(bundle_dir, manifest, "comparison.json")
                if comparison.get("holdfast_revision") != revision:
                    findings.append(
                        f"{bundle_dir.name}: comparison.json holdfast_revision "
                        f"({comparison.get('holdfast_revision')!r}) != {revision!r}"
                    )
                for flag, expected in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
                    if comparison.get(flag) is not expected:
                        findings.append(
                            f"{bundle_dir.name}: comparison.json {flag} must be {expected!r}"
                        )
                findings.extend(_check_reused_from(evidence_root, bundle_dir, comparison, "holdfast_revision"))
            elif kind == "q35":
                report = _load_bundle_member_json(bundle_dir, manifest, "report.json")
                hf = report.get("holdfast")
                if not isinstance(hf, dict) or hf.get("revision") != revision:
                    findings.append(
                        f"{bundle_dir.name}: report.json holdfast.revision != {revision!r}"
                    )
        except (OSError, ValueError, json.JSONDecodeError) as error:
            findings.append(f"replays.{kind}: {error}")

    historical = pin_doc.get("historical_replays")
    if not isinstance(historical, list):
        findings.append(f"{PIN_FILE}: historical_replays must be a list")
    else:
        for index, raw_item in enumerate(historical):
            if not isinstance(raw_item, dict):
                findings.append(f"{PIN_FILE}: historical_replays[{index}] must be an object")
                continue
            try:
                if _check_manifest_entry(evidence_root, raw_item, f"historical_replays[{index}]") is None:
                    findings.append(
                        f"{PIN_FILE}: historical_replays[{index}] manifest missing or SHA-256 mismatch: "
                        f"{raw_item.get('path')!r}"
                    )
            except (OSError, ValueError, json.JSONDecodeError) as error:
                findings.append(f"historical_replays[{index}]: {error}")

    try:
        route_replays(root, pin_doc)
    except (OSError, ValueError) as error:
        findings.append(f"route_replays: {error}")

    if _HEX40_RE.fullmatch(revision) and repo_url:
        url_re = _document_urls(repo_url)
        for rel in cast(list[str], docs):
            path = root / rel
            if not path.is_file():
                findings.append(f"missing pinned document: {rel}")
                continue
            text = path.read_text(encoding="utf-8")
            drifted = sorted({rev for _, rev in url_re.findall(text) if rev != revision})
            if drifted:
                findings.append(
                    f"{rel}: contains stale HoldFast URL revision(s) {drifted}; expected {revision}"
                )
            if rel == "PLAN.md":
                expected_line = f"at revision `{revision}` as the first HoldFast consumer"
                if expected_line not in text:
                    findings.append(f"PLAN.md: missing current pin declaration {expected_line!r}")
                for kind in ("q25ba", "q25bb"):
                    entry = replays.get(kind)
                    if isinstance(entry, dict):
                        mpath = f"{EVIDENCE_REL}/{entry.get('path', '')}"
                        msha = str(entry.get("sha256", ""))
                        if mpath not in text or msha not in text:
                            findings.append(
                                f"PLAN.md: must cite active {kind} manifest {mpath} with SHA256 {msha}"
                            )
            elif rel == "docs/assurance/sail-memory-bindings.md":
                entry = replays.get("q35")
                if isinstance(entry, dict):
                    rel_path = f"../implementation/retained-evidence/{entry.get('path', '')}"
                    msha = str(entry.get("sha256", ""))
                    if rel_path not in text or msha not in text:
                        findings.append(
                            f"{rel}: must cite active q35 manifest {rel_path} with SHA256 {msha}"
                        )
            elif rel == "docs/implementation/comparisons/resident-backend-distribution.md":
                short = revision[:7]
                expected_ref = f"revision [`{short}`]({repo_url.rstrip('/')}/tree/{revision})"
                if expected_ref not in text:
                    findings.append(f"{rel}: missing current tree link {expected_ref!r}")
            if _PIN_MARKER_TAG_RE.search(text) is not None:
                marker_findings = _validate_pin_markers(rel, text)
                if marker_findings:
                    findings.extend(marker_findings)
                elif bundles_ok:
                    cache: dict[tuple[str, str], dict[str, Any]] = {}
                    for match in _PIN_REGION_RE.finditer(text):
                        region_name = match.group("name")
                        try:
                            expected_body = _render_pin_region(
                                region_name,
                                evidence_root=evidence_root,
                                pin_doc=pin_doc,
                                cache=cache,
                            )
                        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
                            findings.append(f"{rel}: cannot render holdfast-pin:{region_name}: {error}")
                            continue
                        if match.group("body") != expected_body:
                            findings.append(
                                f"{rel}: generated holdfast-pin:{region_name} region is out of sync; "
                                "run `python tools/run.py holdfast-pin sync`"
                            )
    return findings


def advance_pin_record(
    pin_doc: Mapping[str, Any],
    new_revision: str,
    new_replays: Mapping[str, dict[str, str]],
    *,
    reuse_toml_sha256: str | None = None,
    licenses_tree_oid: str | None = None,
    menhir_fork_revision: str | None = None,
) -> dict[str, Any]:
    """Return an updated `tools/holdfast-pin.json` payload preserving superseded manifests."""
    _require(_HEX40_RE.fullmatch(new_revision) is not None, f"invalid new revision: {new_revision!r}")
    current = str(pin_doc["revision"])
    updated: dict[str, Any] = json.loads(json.dumps(pin_doc))
    historical = list(cast(list[dict[str, Any]], updated.get("historical_replays", [])))
    seen_paths = {item["path"] for item in historical if "path" in item}

    replays = cast(dict[str, dict[str, str]], updated["replays"])
    for kind, replacement in new_replays.items():
        _require(kind in REPLAY_KINDS, f"unknown replay kind: {kind!r}")
        previous_entry = replays.get(kind)
        if previous_entry is not None and previous_entry.get("path") != replacement.get("path"):
            prev_path = previous_entry["path"]
            if prev_path not in seen_paths:
                historical.insert(
                    0,
                    {
                        "kind": kind,
                        "revision": current,
                        "path": prev_path,
                        "sha256": previous_entry["sha256"],
                    },
                )
                seen_paths.add(prev_path)
        replays[kind] = {
            "path": str(replacement["path"]),
            "sha256": str(replacement["sha256"]),
        }

    updated["previous_revision"] = current
    updated["revision"] = new_revision
    updated["historical_replays"] = historical
    if reuse_toml_sha256 is not None:
        _require(_HEX64_RE.fullmatch(reuse_toml_sha256) is not None, "invalid reuse_toml_sha256")
        updated["reuse_toml_sha256"] = reuse_toml_sha256
    if licenses_tree_oid is not None:
        _require(_HEX40_RE.fullmatch(licenses_tree_oid) is not None, "invalid licenses_tree_oid")
        updated["licenses_tree_oid"] = licenses_tree_oid
    if menhir_fork_revision is not None:
        _require(_HEX40_RE.fullmatch(menhir_fork_revision) is not None, "invalid menhir_fork_revision")
        updated["menhir_fork_revision"] = menhir_fork_revision
    return updated
