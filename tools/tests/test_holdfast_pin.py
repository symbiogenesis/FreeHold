# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for `vos.holdfast_pin` and `run.py holdfast-pin`."""

import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
from copy import deepcopy
from io import StringIO
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.retained import HOLDFAST_FIXTURES, copy_records
from vos import copy_q25bb_client, holdfast_handoff_census, holdfast_pin, holdfast_pin_replay
from vos.cli import holdfast_pin as holdfast_pin_cli
from vos.retained_evidence import ARCHIVE_SUFFIX, read_record

INDEPENDENT_CASES = True
_ROOT = TOOLS.parent
_URL = "https://github.com/symbiogenesis/VelaLang"
_MENHIR_REV = "3" * 40


def _write_bundle(ev_root: Path, directory: str, members: dict[str, object]) -> dict[str, str]:
    bundle_dir = ev_root / directory
    bundle_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, object] = {}
    for name, payload in members.items():
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (bundle_dir / name).write_bytes(raw)
        files[name] = {
            "path": name,
            "encoding": "identity",
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    manifest_raw = (json.dumps({"files": files}, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_bytes(manifest_raw)
    return {
        "path": f"{directory}/manifest.json",
        "sha256": hashlib.sha256(manifest_raw).hexdigest(),
    }


def _git_init_holdfast(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, timeout=30)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, timeout=30)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, timeout=30)
    (repo / "REUSE.toml").write_text("version = 1\n", encoding="utf-8")
    (repo / "LICENSES").mkdir(exist_ok=True)
    (repo / "LICENSES/Apache-2.0.txt").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "tools/toolchain").mkdir(parents=True, exist_ok=True)
    (repo / "tools/toolchain/menhir_fork.py").write_text(
        f'SOURCE_REVISION = "{_MENHIR_REV}"\n', encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, timeout=30)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "initial"], check=True, timeout=30)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, timeout=30).strip()


def _batched_object_ids() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-objects-") as td:
        repo = Path(td)
        before = _git_init_holdfast(repo)
        git = ["git", "-C", str(repo)]
        tree = subprocess.check_output([*git, "rev-parse", f"{before}:LICENSES"], timeout=30).strip()
        blob = subprocess.check_output([*git, "rev-parse", f"{before}:LICENSES/Apache-2.0.txt"], timeout=30).strip()
        link = b"1" * len(blob)
        special = ":(glob)[a]*é\tline\nend"
        # Write Git tree entries directly so every host exercises the same path bytes.
        entries = (b"040000 tree " + tree + b"\tLICENSES\0"
                   b"100644 blob " + blob + b"\t" + special.encode() + b"\0"
                   b"160000 commit " + link + b"\tdep\0")
        after = subprocess.check_output([*git, "mktree", "-z"], input=entries, timeout=30).decode().strip()
        paths = ["LICENSES", "LICENSES/Apache-2.0.txt", "REUSE.toml", special, "dep", "absent"]
        for rev, missing in ((before, {special, "dep", "absent"}), (after, {"REUSE.toml", "absent"})):
            expected: dict[str, str | None] = dict.fromkeys(paths, cast(str | None, None))
            for path in paths:
                if path not in missing:
                    expected[path] = subprocess.check_output(
                        [*git, "rev-parse", f"{rev}:{path}"], timeout=30,
                    ).decode().strip()
            with patch.object(holdfast_pin_replay, "_git", wraps=holdfast_pin_replay._git) as run:
                actual = holdfast_pin_replay._git_oids(repo, rev, paths)
            ensure(actual == expected, f"object IDs differ: {actual!r} != {expected!r}")
            ensure(run.call_count == 1, "a small object inventory requires one Git invocation")
        many_paths = [f"missing-{index:03}-" + "x" * 100 for index in range(100)]
        actual = holdfast_pin_replay._git_oids(repo, after, [*many_paths, special])
        ensure(all(actual[path] is None for path in many_paths) and actual[special] == blob.decode(),
               "a path in a later command-line batch must retain its object identity")
        try:
            holdfast_pin_replay._git_oids(repo, "unavailable-revision", ["absent"])
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("a missing revision must not look like a missing path")


def _make_fixture(base: Path) -> tuple[Path, Path, str]:
    hf_repo = base / "HoldFast"
    rev = _git_init_holdfast(hf_repo)
    reuse_sha = hashlib.sha256((hf_repo / "REUSE.toml").read_bytes()).hexdigest()
    lic_tree = subprocess.check_output(["git", "-C", str(hf_repo), "rev-parse", "HEAD:LICENSES"], text=True, timeout=30).strip()

    vos_root = base / "FreeHold"
    ev_root = vos_root / holdfast_pin.EVIDENCE_REL
    replays = {
        "q25ba": _write_bundle(ev_root, "holdfast-q25ba-test", {
            "comparison.json": {"producer_revision": rev},
            "handoff-verify.json": {
                "git_revision": rev,
                "artifact_accepted": False,
                "production_admission": False,
                "full_machine_refinement_closed": False,
            },
        }),
        "q25bb": _write_bundle(ev_root, "holdfast-q25bb-test", {
            "comparison.json": {"holdfast_revision": rev, **copy_q25bb_client.NON_ACCEPTANCE_FLAGS},
        }),
        "q35": _write_bundle(ev_root, "holdfast-q35-test", {
            "report.json": {
                "holdfast": {
                    "revision": rev,
                    "previous_revision": rev,
                    "producer_contracts": {"q25am": {}},
                    "changed_producer_files": [],
                },
                "retained_caller_replay": {
                    "historical_closed_declarations": 1079,
                    "historical_recursive_kernel_axioms": ["ax1"],
                },
                "focused_tests": {"test_sail_emitter_qualification": {"cases": 9}},
            },
        }),
    }
    docs = {
        "PLAN.md": (
            f"at revision `{rev}` as the first HoldFast consumer "
            f"[Q25ba]({holdfast_pin.EVIDENCE_REL}/{replays['q25ba']['path']}) "
            f"SHA256 `{replays['q25ba']['sha256']}` "
            f"[Q25bb]({holdfast_pin.EVIDENCE_REL}/{replays['q25bb']['path']}) "
            f"SHA256 `{replays['q25bb']['sha256']}` "
            f"[HoldFast]({_URL}/blob/{rev}/PLAN.md#q25ba)\n"
        ),
        "THIRD-PARTY.md": f"[REUSE]({_URL}/blob/{rev}/REUSE.toml)\n",
        "docs/assurance/sail-memory-bindings.md": (
            f"[Q35](../implementation/retained-evidence/{replays['q35']['path']}) "
            f"SHA256 `{replays['q35']['sha256']}` "
            f"[Entry]({_URL}/blob/{rev}/docs/language/first-release.md#foreign-entry)\n"
        ),
        "docs/implementation/comparisons/resident-backend-distribution.md": (
            f"uses HoldFast revision [`{rev[:7]}`]({_URL}/tree/{rev})\n"
        ),
    }
    for rel, text in docs.items():
        path = vos_root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    (vos_root / "tools").mkdir(parents=True, exist_ok=True)
    pin_doc: dict[str, Any] = {
        "schema": holdfast_pin.SCHEMA,
        "repository_url": _URL,
        "revision": rev,
        "previous_revision": rev,
        "reuse_toml_sha256": reuse_sha,
        "licenses_tree_oid": lic_tree,
        "menhir_fork_revision": _MENHIR_REV,
        "pinned_documents": list(docs),
        "replays": replays,
        "historical_replays": [],
    }
    holdfast_pin.write_pin(vos_root, pin_doc)
    return vos_root, hf_repo, rev


def _live_pin_passes() -> None:
    findings = holdfast_pin.check_pin(_ROOT)
    ensure(not findings, "live HoldFast pin check failed:\n  " + "\n  ".join(findings))


def _frontend_impact() -> None:
    for path in ("tools/cheriasm-pin.json", "tools/cheriasm/image.py", "tools/toolchain/cheriasm_pin.py",
                 "tools/generated/dialect-table.json"):
        ensure(path.startswith(holdfast_pin.Q25BA_IMPACT_PREFIXES)
               and path.startswith(holdfast_pin.Q25BB_IMPACT_PREFIXES), f"missing assembler input {path}")
        ensure(not holdfast_pin_replay.q25ba_reuse_eligible([path])
               and not holdfast_pin_replay.q25bb_reuse_eligible([path]), f"assembler input permits reuse: {path}")
    for source in ("parser/parser.mly", "parser.py", "native_runtime.py", "import_reads.py", "elaborate_statements.py",
                   "loans.py", "loan_saturation.py", "regions.py"):
        path = f"tools/toolchain/{source}"
        ensure(path.startswith(holdfast_pin.Q25BA_IMPACT_PREFIXES), f"missing packet input {path}")
        ensure(path.startswith(holdfast_pin.Q25BB_IMPACT_PREFIXES), f"missing copy input {path}")
        ensure(not holdfast_pin_replay.q25ba_reuse_eligible([path])
               and not holdfast_pin_replay.q25bb_reuse_eligible([path]),
               f"shared frontend input permits reuse: {path}")


def _stale_url_refused_and_repaired() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, rev = _make_fixture(Path(td))
        ensure(holdfast_pin.check_pin(vos_root) == [], "clean fixture must pass")
        tp = vos_root / "THIRD-PARTY.md"
        original = tp.read_text(encoding="utf-8") + f"[tree]({_URL}/tree/{rev}#overview)\n"
        for stale in ("a" * 40, "main", rev[:7], rev + "0", rev + "-branch"):
            changed = original.replace(rev, stale)
            tp.write_text(changed, encoding="utf-8")
            findings = holdfast_pin.check_pin(vos_root)
            ensure(any("stale HoldFast URL" in f for f in findings), f"expected stale URL finding for {stale}")
            synced = holdfast_pin.sync_documents(vos_root, holdfast_pin.load_pin(vos_root))
            if stale in ("a" * 40, "main"):
                ensure(synced["changed"] == ["THIRD-PARTY.md"], f"unexpected sync result: {synced}")
                ensure(tp.read_text(encoding="utf-8") == original, "sync altered the target or fragment")
                ensure(holdfast_pin.check_pin(vos_root) == [], "repaired fixture must pass")
            else:
                ensure(tp.read_text(encoding="utf-8") == changed, "ambiguous ref silently rewritten")


def _manifest_digest_mismatch_refused() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, _ = _make_fixture(Path(td))
        pin_doc = holdfast_pin.load_pin(vos_root)
        pin_doc["replays"]["q25ba"]["sha256"] = "0" * 64
        holdfast_pin.write_pin(vos_root, pin_doc)
        findings = holdfast_pin.check_pin(vos_root)
        ensure(any("replays.q25ba manifest missing or SHA-256 mismatch" in f for f in findings), str(findings))


def _manifest_json_uses_verified_bytes() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        root = Path(td)
        manifest = root / "bundle" / "manifest.json"
        manifest.parent.mkdir()
        raw = b'{\r\n"files": {}\r\n}\r\n'
        manifest.write_bytes(raw)
        entry = {"path": "bundle/manifest.json", "sha256": hashlib.sha256(raw).hexdigest()}
        with patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
            checked = holdfast_pin._check_manifest_entry(root, entry, "test")
        ensure(checked == (manifest.resolve(), {"files": {}}), f"incorrect verification: {checked}")
        ensure(opened.call_count == 1, f"expected one manifest read, got {opened.call_count}")


def _archived_member() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        source, fixture = root / "bundle", root / "fixture"
        source.mkdir()
        name = "comparison.json"
        raw = b'{"ok": true}\r\n'
        entry = {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        manifest = {"files": {name: entry}}
        archive = source / (name + ARCHIVE_SUFFIX)
        archive.write_bytes(gzip.compress(raw))
        ensure(holdfast_pin._load_bundle_member_json(source, manifest, name) == {"ok": True},
               "archived bytes must satisfy the original member binding")
        copy_records(source, fixture)
        copy_records(source, fixture)  # Readiness and Q35 share this bundle.
        ensure((fixture / name).read_bytes() == raw and not (fixture / archive.name).exists(),
               "mutable fixture must contain the original logical bytes only")
        (fixture / name).write_bytes(b"mutation")
        try:
            copy_records(source, fixture)
        except FileExistsError:
            ensure((fixture / name).read_bytes() == b"mutation", "fixture collision replaced a mutation")
        else:
            raise AssertionError("fixture copy permitted a destination collision")
        archive.write_bytes(gzip.compress(raw.replace(b"true", b"null")))
        try:
            holdfast_pin._load_bundle_member_json(source, manifest, name)
        except ValueError as exc:
            ensure("digest or byte count mismatch" in str(exc), str(exc))
        else:
            raise AssertionError("modified archived member passed the original digest")


def _non_acceptance_flag_refused() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, rev = _make_fixture(Path(td))
        pin_doc = holdfast_pin.load_pin(vos_root)
        ev_root = vos_root / holdfast_pin.EVIDENCE_REL
        pin_doc["replays"]["q25bb"] = _write_bundle(ev_root, "holdfast-q25bb-bad", {
            "comparison.json": {"holdfast_revision": rev, **copy_q25bb_client.NON_ACCEPTANCE_FLAGS, "production_admission": True},
        })
        holdfast_pin.write_pin(vos_root, pin_doc)
        findings = holdfast_pin.check_pin(vos_root)
        ensure(any("production_admission must be False" in f for f in findings), str(findings))


def _mismatched_report_revision_refused() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, _ = _make_fixture(Path(td))
        pin_doc = holdfast_pin.load_pin(vos_root)
        ev_root = vos_root / holdfast_pin.EVIDENCE_REL
        pin_doc["replays"]["q35"] = _write_bundle(ev_root, "holdfast-q35-bad", {
            "report.json": {"holdfast": {"revision": "b" * 40}},
        })
        holdfast_pin.write_pin(vos_root, pin_doc)
        findings = holdfast_pin.check_pin(vos_root)
        ensure(any("report.json holdfast.revision !=" in f for f in findings), str(findings))


def _license_change_refused_unless_acknowledged() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, hf_repo, _ = _make_fixture(Path(td))
        (hf_repo / "REUSE.toml").write_text("version = 2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(hf_repo), "add", "REUSE.toml"], check=True, timeout=30)
        subprocess.run(["git", "-C", str(hf_repo), "commit", "-q", "-m", "license-change"], check=True, timeout=30)
        new_rev = subprocess.check_output(["git", "-C", str(hf_repo), "rev-parse", "HEAD"], text=True, timeout=30).strip()
        info = holdfast_pin.inspect_holdfast(hf_repo, holdfast_pin.load_pin(vos_root), new_rev)
        ensure(info["reuse_toml_changed"] is True, "expected reuse_toml_changed=True")
        with patch.object(holdfast_pin_cli, "find_root", lambda: vos_root):
            rc = holdfast_pin_cli.main(["sync", "--holdfast", str(hf_repo), "--revision", new_rev, "--dry-run"])
            ensure(rc == 1, f"sync without acknowledgement must refuse, got rc={rc}")
            rc_ack = holdfast_pin_cli.main([
                "sync", "--holdfast", str(hf_repo), "--revision", new_rev,
                "--acknowledge-license-change", "--dry-run",
            ])
            ensure(rc_ack == 0, f"sync with acknowledgement must succeed, got rc={rc_ack}")


def _advance_pin_record_preserves_history() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, rev = _make_fixture(Path(td))
        pin_doc = holdfast_pin.load_pin(vos_root)
        new_rev = "c" * 40
        updated = holdfast_pin.advance_pin_record(
            pin_doc,
            new_rev,
            {"q25ba": {"path": "holdfast-q25ba-new/manifest.json", "sha256": "1" * 64}},
        )
        ensure(updated["previous_revision"] == rev and updated["revision"] == new_rev, "revision advance mismatch")
        ensure(
            any(item["path"] == pin_doc["replays"]["q25ba"]["path"] for item in updated["historical_replays"]),
            "superseded q25ba manifest not preserved in historical_replays",
        )
        updated_again = holdfast_pin.advance_pin_record(updated, "d" * 40, {})
        paths = [item["path"] for item in updated_again["historical_replays"]]
        ensure(len(paths) == len(set(paths)), "historical_replays must not duplicate paths")


def _generated_regions_synced_and_drift_refused() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, _ = _make_fixture(Path(td))
        sb = vos_root / "docs/assurance/sail-memory-bindings.md"
        sb.write_text(
            sb.read_text(encoding="utf-8")
            + "\n<!-- holdfast-pin:q35-bindings:start -->\nplaceholder\n<!-- holdfast-pin:q35-bindings:end -->\n",
            encoding="utf-8",
        )
        findings = holdfast_pin.check_pin(vos_root)
        ensure(any("generated holdfast-pin:q35-bindings region is out of sync" in f for f in findings), str(findings))

        synced = holdfast_pin.sync_documents(vos_root, holdfast_pin.load_pin(vos_root))
        ensure(synced["changed"] == ["docs/assurance/sail-memory-bindings.md"], str(synced))
        ensure(holdfast_pin.check_pin(vos_root) == [], "synced marker region must pass")

        text = sb.read_text(encoding="utf-8")
        sb.write_text(text.replace("1,079", "999"), encoding="utf-8")
        drifted = holdfast_pin.check_pin(vos_root)
        ensure(any("generated holdfast-pin:q35-bindings region is out of sync" in f for f in drifted), str(drifted))

        sb.write_text(text.replace(":end -->", ":missing -->"), encoding="utf-8")
        unclosed = holdfast_pin.check_pin(vos_root)
        ensure(any("unclosed holdfast-pin:q35-bindings:start" in f for f in unclosed), str(unclosed))


def _publish_staged_auto_checks_and_cleans_staging() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-pin-") as td:
        vos_root, _, rev = _make_fixture(Path(td))
        plan_path = vos_root / "PLAN.md"
        plan_path.write_text(
            plan_path.read_text(encoding="utf-8")
            + "\n<!-- holdfast-pin:q25ba:start -->\nplaceholder\n<!-- holdfast-pin:q25ba:end -->\n"
            + "<!-- holdfast-pin:q25bb:start -->\nplaceholder\n<!-- holdfast-pin:q25bb:end -->\n",
            encoding="utf-8",
        )
        sb_path = vos_root / "docs/assurance/sail-memory-bindings.md"
        sb_path.write_text(
            sb_path.read_text(encoding="utf-8")
            + "\n<!-- holdfast-pin:q35-bindings:start -->\nplaceholder\n<!-- holdfast-pin:q35-bindings:end -->\n",
            encoding="utf-8",
        )
        pin_doc = holdfast_pin.load_pin(vos_root)
        next_rev = "e" * 40
        staging_dir = vos_root / "out/holdfast-pin-staging"
        staging_dir.mkdir(parents=True, exist_ok=True)
        payloads = {
            "q25ba": (
                "holdfast-q25ba-next",
                "PLAN.md",
                "comparison.json",
                {
                    "producer_revision": next_rev,
                    "previous_revision": rev,
                    "source_closure_count": 711,
                    "local_producer_count": 27,
                    "focused_test_cases": {"test_holdfast_first_slice": 37, "verifiedos-holdfast": 19},
                    "release_closure_cases": 5,
                    "portable_handoff_verification": {"proof_replayed": False},
                    "matching_elf_sha256": {"a.elf": "0" * 64},
                    "matched_base_target_calls": 9,
                    "matched_perturbed_target_calls": 25,
                    "gallina_unchanged": True,
                    "generated_parser_changes": {"lexer.ml": {}, "parser.ml": {}, "parser.mli": {}},
                    "gallina_sha256": "1" * 64,
                    "first_slice_proof_exports": 84,
                    "source_classifier": {"theorems": ["t1"]},
                    "assumption_log_changes": {"PacketSourceCorrespondence.assumptions.log": {}},
                    "layout_and_guard_theorems": ["l1"],
                    "solver_trusted_axioms": [],
                    "readiness_audits": {
                        "Q25ap_entry_audit": {"cases": 10, "theorems": 9},
                        "Q25at_source_core": {
                            "core_theorems": 2, "binding_theorems": 3,
                            "helper_bodies": 2, "helper_calls": 2, "helper_syntax_theorems": 1,
                            "validator_body_syntax_theorems": 1, "declaration_syntax_theorems": 1,
                            "declarations": 5, "destination_frame_theorems": ["metadata", "suffix"],
                        },
                        "Q25fe_smt_trial": {"discharged_in_fragment": 12},
                    },
                },
            ),
            "q25bb": (
                "holdfast-q25bb-next",
                "PLAN.md",
                "comparison.json",
                {
                    "holdfast_revision": next_rev,
                    "previous_holdfast_revision": rev,
                    "prepared_outputs_matched": 9,
                    "matching_target_elfs_and_normalized_traces": 16,
                    "matching_native_exit_comparisons": 5,
                    "fixed_development_join": {"service_rx_bytes": 5436, "public_abi_offsets": {"init": 0}},
                    "holdfast_local_qualification": {"theorems": 12},
                    "holdfast_package_cases": {"checked_claims": 111},
                    **copy_q25bb_client.NON_ACCEPTANCE_FLAGS,
                },
            ),
            "q35": (
                "holdfast-q35-next",
                "docs/assurance/sail-memory-bindings.md",
                "report.json",
                {
                    "holdfast": {
                        "revision": next_rev,
                        "previous_revision": rev,
                        "producer_contracts": {"q25am": {}},
                        "changed_producer_files": [],
                    },
                    "retained_caller_replay": {
                        "historical_closed_declarations": 1079,
                        "historical_recursive_kernel_axioms": ["ax1"],
                    },
                    "focused_tests": {"test_sail_emitter_qualification": {"cases": 9}},
                },
            ),
        }
        bundles: dict[str, object] = {}
        for kind, (bname, note_rel, member_name, obj) in payloads.items():
            bdir = staging_dir / bname
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / member_name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            bundles[kind] = {
                "bundle_name": bname,
                "note_rel": note_rel,
                "label": f"Next {kind}",
                "members": [{"source_rel": f"{bname}/{member_name}", "path": member_name, "encoding": "identity"}],
            }
        staging_manifest = staging_dir / "staging.json"
        staging_manifest.write_text(
            json.dumps({
                "schema": "verifiedos-holdfast-pin-staging/1",
                "previous_revision": rev,
                "target_revision": next_rev,
                "reuse_toml_sha256": pin_doc["reuse_toml_sha256"],
                "licenses_tree_oid": pin_doc["licenses_tree_oid"],
                "menhir_fork_revision": pin_doc["menhir_fork_revision"],
                "results": {},
                "bundles": bundles,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        summary = holdfast_pin_replay.publish_staged(vos_root, staging_manifest)
        ensure(not staging_dir.exists(), "staging directory under out/ must be removed after publish")
        ensure(summary["target_revision"] == next_rev, "target revision mismatch")
        ensure(holdfast_pin.PIN_FILE in summary["paths_to_stage"], "missing pin file in paths_to_stage")
        ensure(holdfast_pin.check_pin(vos_root) == [], "published fixture must pass check_pin")
        rendered = plan_path.read_text(encoding="utf-8")
        ensure("generated lexer, parser and token interface" in rendered
               and "parser interface, lowered C" not in rendered, rendered)
        ensure("Q25at authored packet source-core binding (8 zero-axiom theorems)" in rendered, rendered)
        ensure("The helper parser equation binds 2 authored bodies and 2 call statements." in rendered, rendered)
        ensure("bind the complete validator body and 5 declarations." in rendered, rendered)
        ensure("adds 2 frame laws for destination metadata and the original suffix." in rendered, rendered)
        ensure("reviewed additional theorem and assumption-log evidence." in rendered, rendered)


def _reuse_eligibility_fail_closed() -> None:
    ensure(holdfast_pin_replay.q25ba_reuse_eligible(["PLAN.md", "docs/assurance/completion-log.md"]),
           "pure doc edits must allow q25ba reuse")
    for path in (
        "tools/toolchain/first_slice.py",
        "examples/first_slice.hf",
        "docs/tooling/packet-walkthrough.md",
        "docs/assurance/workflow-contract.md",
        "unknown-file.txt",
    ):
        ensure(not holdfast_pin_replay.q25ba_reuse_eligible([path]),
               f"q25ba reuse must refuse {path}")

    ensure(holdfast_pin_replay.q25bb_reuse_eligible(["PLAN.md", "examples/first_slice.hf", "docs/language/first-release.md"]),
           "non-q25bb edits must allow q25bb reuse")
    for path in (
        "tools/toolchain/copy_service_trial.py",
        "examples/copy_service.hf",
        "tools/rocq/copy_service_laws.v",
        "tools/tests/test_holdfast_copy_service_trial.py",
        "tools/tests/fixtures/q25bb-copy-client.c",
        "docs/assurance/workflow-contract.md",
        "unknown-file.txt",
    ):
        ensure(not holdfast_pin_replay.q25bb_reuse_eligible([path]),
               f"q25bb reuse must refuse {path}")


def _reused_bundles_checked_and_refused_on_tamper_or_chain() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-reuse-") as td:
        vos_root, _, orig_rev = _make_fixture(Path(td))
        plan_path = vos_root / "PLAN.md"
        plan_path.write_text(
            plan_path.read_text(encoding="utf-8")
            + "\n<!-- holdfast-pin:q25ba:start -->\nplaceholder\n<!-- holdfast-pin:q25ba:end -->\n"
            + "<!-- holdfast-pin:protected-entry:start -->\nplaceholder\n<!-- holdfast-pin:protected-entry:end -->\n"
            + "<!-- holdfast-pin:q25bb:start -->\nplaceholder\n<!-- holdfast-pin:q25bb:end -->\n",
            encoding="utf-8",
        )
        sb_path = vos_root / "docs/assurance/sail-memory-bindings.md"
        sb_path.write_text(
            sb_path.read_text(encoding="utf-8")
            + "\n<!-- holdfast-pin:q35-bindings:start -->\nplaceholder\n<!-- holdfast-pin:q35-bindings:end -->\n",
            encoding="utf-8",
        )
        ev_root = vos_root / holdfast_pin.EVIDENCE_REL
        pin_doc = holdfast_pin.load_pin(vos_root)
        orig_q25ba = pin_doc["replays"]["q25ba"]
        orig_q25bb = pin_doc["replays"]["q25bb"]
        reused_rev = "e" * 40
        reused_q25ba = _write_bundle(ev_root, "holdfast-q25ba-reused", {
            "comparison.json": {
                "producer_revision": reused_rev,
                "previous_revision": orig_rev,
                "replay_mode": "reused",
                "reused_from": {"revision": orig_rev, **orig_q25ba},
                "source_closure_count": 711,
                "local_producer_count": 27,
                "focused_test_cases": {"test_holdfast_first_slice": 37, "verifiedos-holdfast": 21},
                "matching_elf_sha256": {"a.elf": "0" * 64},
                "matching_protected_entry_fields": {"short": {}},
                "artifact_accepted": False,
                "production_admission": False,
                "full_machine_refinement_closed": False,
            },
        })
        reused_q25bb = _write_bundle(ev_root, "holdfast-q25bb-reused", {
            "comparison.json": {
                "holdfast_revision": reused_rev,
                "previous_holdfast_revision": orig_rev,
                "replay_mode": "reused",
                "reused_from": {"revision": orig_rev, **orig_q25bb},
                "prepared_outputs_matched": 9,
                "matching_target_elfs_and_normalized_traces": 16,
                "matching_native_exit_comparisons": 5,
                "fixed_development_join": {"service_rx_bytes": 5436, "public_abi_offsets": {"init": 0}},
                "holdfast_local_qualification": {"theorems": 12},
                "holdfast_package_cases": {"checked_claims": 111},
                **copy_q25bb_client.NON_ACCEPTANCE_FLAGS,
            },
        })
        reused_q35 = _write_bundle(ev_root, "holdfast-q35-reused", {
            "report.json": {
                "holdfast": {
                    "revision": reused_rev,
                    "previous_revision": orig_rev,
                    "producer_contracts": {"q25am": {}},
                    "changed_producer_files": [],
                },
                "retained_caller_replay": {
                    "historical_closed_declarations": 1079,
                    "historical_recursive_kernel_axioms": ["ax1"],
                },
                "focused_tests": {"test_sail_emitter_qualification": {"cases": 9}},
            },
        })
        updated = holdfast_pin.advance_pin_record(
            pin_doc, reused_rev, {"q25ba": reused_q25ba, "q25bb": reused_q25bb, "q35": reused_q35},
        )
        holdfast_pin.write_pin(vos_root, updated)
        holdfast_pin.sync_documents(vos_root, updated)
        ensure(holdfast_pin.check_pin(vos_root) == [], "valid reused bundle must pass check_pin")
        plan_text = plan_path.read_text(encoding="utf-8")
        ensure(
            f"originating full replay at `{orig_rev[:7]}`" in plan_text
            and "without re-running unchanged HoldFast builds" in plan_text,
            f"reused doc prose missing honest reuse wording:\n{plan_text}",
        )

        # Bad reused_from SHA-256 must fail.
        bad_sha_q25ba = _write_bundle(ev_root, "holdfast-q25ba-badsha", {
            "comparison.json": {
                "producer_revision": reused_rev,
                "replay_mode": "reused",
                "reused_from": {"revision": orig_rev, "path": orig_q25ba["path"], "sha256": "0" * 64},
            },
        })
        bad_pin = holdfast_pin.advance_pin_record(updated, reused_rev, {"q25ba": bad_sha_q25ba})
        holdfast_pin.write_pin(vos_root, bad_pin)
        findings = holdfast_pin.check_pin(vos_root)
        ensure(any("reused_from manifest missing or SHA-256 mismatch" in f for f in findings), str(findings))

        # Chained reuse (reused_from pointing to another reused bundle) must fail.
        chained_rev = "f" * 40
        chained_q25ba = _write_bundle(ev_root, "holdfast-q25ba-chained", {
            "comparison.json": {
                "producer_revision": chained_rev,
                "replay_mode": "reused",
                "reused_from": {"revision": reused_rev, **reused_q25ba},
            },
        })
        chained_pin = holdfast_pin.advance_pin_record(updated, chained_rev, {"q25ba": chained_q25ba})
        holdfast_pin.write_pin(vos_root, chained_pin)
        chain_findings = holdfast_pin.check_pin(vos_root)
        ensure(any("not another reused bundle" in f for f in chain_findings), str(chain_findings))


def _cli_forwards_fresh_flag() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-fresh-") as td:
        vos_root, hf_repo, _ = _make_fixture(Path(td))
        captured: dict[str, Any] = {}

        def fake_run_update(*_args: object, **kwargs: object) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

        with (
            patch.object(holdfast_pin_cli, "find_root", return_value=vos_root),
            patch.object(holdfast_pin_cli.sys, "platform", "linux"),
            patch.object(holdfast_pin_replay, "run_update", side_effect=fake_run_update),
        ):
            rc = holdfast_pin_cli.main(["update", "--holdfast", str(hf_repo), "--fresh"])
        ensure(rc == 0 and captured.get("fresh") is True, f"expected fresh=True, got {captured!r}")


def _prepared_pilot_scope() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-prepared-") as td:
        root, repo, revision = _make_fixture(Path(td))
        pilot = Path(td) / "prepared"
        staged = {"previous_revision": revision, "target_revision": "a" * 40, "results": {}}
        with (
            patch.object(holdfast_pin_cli, "find_root", return_value=root),
            patch.object(holdfast_pin_replay, "stage_replay", return_value=staged) as stage,
        ):
            header = pilot.parent / "packet-header.json"
            header.write_bytes(b"original")
            digest = holdfast_pin_replay._sha256(header.read_bytes())
            rc = holdfast_pin_cli.main(["replay", "--holdfast", str(repo), "--prepared-pilot", str(pilot),
                                        "--prepared-header-sha256", digest, "--prepared-history-sha256", "b" * 64])
        ensure(rc == 0 and stage.call_args.kwargs["prepared_pilot"] == pilot, "prepared pilot directory lost")
        ensure(stage.call_args.kwargs["prepared_header_sha256"] == digest, "prepared header identity lost")
        ensure(stage.call_args.kwargs["prepared_history_sha256"] == "b" * 64, "prepared history identity lost")
        ensure(holdfast_pin_replay._prepared_report(pilot, digest, header.name) == b"original", "prepared header lost")
        header.write_bytes(b"substituted")
        try:
            holdfast_pin_replay._prepared_report(pilot, digest, header.name)
        except ValueError as error:
            ensure("digest differs" in str(error), str(error))
        else:
            raise AssertionError("accepted a changed packet header")

        inspection = {
            "target_revision": staged["target_revision"], "already_current": False,
            "reuse_toml_changed": False, "licenses_tree_changed": False, "menhir_fork_changed": False,
        }
        with patch.object(holdfast_pin, "inspect_holdfast", return_value=inspection):
            for directory, sha in ((None, digest), (pilot, "invalid")):
                try:
                    holdfast_pin_replay.stage_replay(
                        root, repo, date_stamp="20261221", staging_dir=root / "out",
                        prepared_pilot=directory, prepared_header_sha256=sha,
                    )
                except ValueError as error:
                    ensure("--prepared-header-sha256" in str(error), str(error))
                else:
                    raise AssertionError("accepted unbound prepared header")
            for directory, sha in ((None, digest), (pilot, "invalid")):
                try:
                    holdfast_pin_replay.stage_replay(
                        root, repo, date_stamp="20261227", staging_dir=root / "out",
                        prepared_pilot=directory, prepared_history_sha256=sha,
                    )
                except ValueError as error:
                    ensure("--prepared-history-sha256" in str(error), str(error))
                else:
                    raise AssertionError("accepted unbound prepared histories")
            for fresh, scopes in ((True, ("q25ba",)), (False, ("q35",))):
                try:
                    holdfast_pin_replay.stage_replay(
                        root, repo, date_stamp="20261215", staging_dir=root / "out",
                        fresh=fresh, only=scopes, prepared_pilot=pilot,
                    )
                except ValueError as error:
                    ensure("--prepared-pilot" in str(error), str(error))
                else:
                    raise AssertionError("accepted incompatible prepared pilot options")


def _local_dependencies() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp)
        main = parent / "FreeHold"
        lane = main / ".worktrees" / "worker"
        for root in (main, lane):
            ensure(holdfast_pin.default_holdfast_repo(root) == parent.resolve() / "HoldFast",
                   "isolated replay did not find the sibling HoldFast checkout")
        gitfanout, assembler = parent / "GitFanout", parent / "CheriAsm"
        gitfanout.mkdir()
        env = {"GITFANOUT_OFFLINE": "1"}
        holdfast_pin_replay._local_dependencies(env, main)
        ensure(env == {"GITFANOUT_OFFLINE": "1"}, "selected a plain sibling directory")
        (gitfanout / ".git").mkdir()
        assembler.mkdir()
        (assembler / ".git").touch()
        holdfast_pin_replay._local_dependencies(env, lane)
        ensure(env == {"GITFANOUT_REPO": str(gitfanout), "CHERIASM_REPO": str(assembler),
                       "GITFANOUT_OFFLINE": "1"}, "worker did not inherit primary dependency locations")
        explicit = {"GITFANOUT_REPO": "custom/gitfanout", "CHERIASM_REPO": "custom/assembler"}
        env = explicit.copy()
        holdfast_pin_replay._local_dependencies(env, main)
        ensure(env == explicit, "replaced explicit dependency locations")


def _optimized_replay_probes() -> None:
    # Run the same scripts in isolated optimized interpreters. Stand in for the
    # external proof tools, compiler and prior revision with tiny fixed inputs.
    fixture = """
import subprocess, sys
from pathlib import Path
from unittest.mock import MagicMock
toolchain = sys.modules["toolchain"] = MagicMock()
proof = toolchain.first_slice.PACKET_SOURCE_PROOF
proof.source = "original.v"
proof.evidence.return_value = "checked"
proof.audit.return_value = "audit"
toolchain.proofenv.rocq_command.return_value = ["original.v"]
toolchain.proofenv.rocqchk_command.return_value = ["original.v"]
toolchain.copy_service_trial.COPY_SERVICE_EXAMPLE = "original.v"
toolchain.sync_lowering.lower_module.return_value.c_source = "lowered"
toolchain.copy_service_trial._render_vos_copy_service_header.return_value = Path("adapter").read_text(encoding="utf-8")
subprocess.check_output = lambda *a, **kw: b'def _render_vos_copy_service_header(source): return "prior"'
"""
    with tempfile.TemporaryDirectory(prefix="vos-hf-probes-") as td:
        root = Path(td)

        def run(script: str, *args: str, refuse: bool = False) -> None:
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-O", "-c", fixture + script, *args],
                cwd=root, capture_output=True, text=True, timeout=30, check=False)
            if refuse:
                ensure(result.returncode != 0 and "ValueError" in result.stderr,
                       f"optimized probe missed a mismatch: {result.stdout} {result.stderr}")
            else:
                ensure(result.returncode == 0 and isinstance(json.loads(result.stdout), dict), result.stderr)

        receipt = {"directory": ".", "steps": [{"log": "PacketSourceCorrespondence.assumptions.log"}],
                   "packet_source_correspondence": "checked"}
        files = {"original.v": "proof", "packet_source_correspondence.v": "proof",
                 "PacketSourceCorrespondenceAssumptions.v": "audit",
                 "PacketSourceCorrespondence.kernel.log": "", "FirstSlice.kernel.log": "",
                 "tools/opam/rocq.lock": "", "tools/toolchain/copy_service_trial.py": "",
                 "receipt.json": json.dumps(receipt), "adapter": "current"}
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        run(holdfast_pin_replay._PROOF_PROBE, "receipt.json", ".")
        for name, changed in (
            ("receipt.json", json.dumps({**receipt, "packet_source_correspondence": "changed"})),
            ("packet_source_correspondence.v", "changed"), ("PacketSourceCorrespondenceAssumptions.v", "changed"),
        ):
            (root / name).write_text(changed, encoding="utf-8")
            run(holdfast_pin_replay._PROOF_PROBE, "receipt.json", ".", refuse=True)
            (root / name).write_text(files[name], encoding="utf-8")
        run(holdfast_pin_replay._ADAPTER_PROBE, ".", "pin", ".")
        (root / "adapter").write_text("prior", encoding="utf-8")
        run(holdfast_pin_replay._ADAPTER_PROBE, ".", "pin", ".", refuse=True)


def _effect_syntax_replay_refuses_substitutions() -> None:
    before, after = holdfast_pin_replay._EFFECT_SYNTAX_REVISIONS
    field = "lowered_c_sha256"
    old, new = holdfast_pin_replay._EFFECT_SYNTAX_DIGESTS[field]
    compare = holdfast_pin_replay._check_effect_syntax_digests
    ensure(
        compare(before, after, {field: old}, {field: new})
        == {field: {"previous_sha256": old, "current_sha256": new}},
        "reviewed source provenance change was refused",
    )
    ensure(compare(after, "0" * 40, {field: new}, {field: new}) == {},
           "later pins must compare unchanged digests normally")
    for target, candidate in ((after, old), (after, "0" * 64), ("0" * 40, new)):
        try:
            compare(before, target, {field: old}, {field: candidate})
        except ValueError as error:
            ensure(field in str(error), str(error))
        else:
            raise AssertionError("unreviewed source provenance was accepted")


def _guarded_quantifier_transition_refuses_substitutions() -> None:
    before, after = holdfast_pin_replay._GUARDED_QUANTIFIER_REVISIONS
    pairs = holdfast_pin_replay._GUARDED_QUANTIFIER_DIGESTS
    old = {key: pair[0] for key, pair in pairs.items()}
    new = {key: pair[1] for key, pair in pairs.items()}
    compare = holdfast_pin_replay._check_effect_syntax_digests
    ensure(len(compare(before, after, old, new)) == len(pairs), "reviewed transition refused")
    for key in pairs:
        try:
            compare(before, after, old, new | {key: old[key]})
        except ValueError as error:
            ensure(key in str(error), str(error))
        else:
            raise AssertionError(f"stale {key} accepted")
    try:
        compare(before, "0" * 40, old, new)
    except ValueError:
        pass
    else:
        raise AssertionError("unreviewed syntax change accepted")


def _execution_input_transition() -> None:
    before, after = holdfast_pin_replay._PYTHON_REVISIONS
    old, new = holdfast_pin_replay._PYTHON_DIGESTS
    inputs = {"python": old, "profile": "1" * 64, "simulator": "2" * 64, "ccomp": "3" * 64}
    updated = inputs | {"python": new}
    check = holdfast_pin_replay._compare_execution_inputs
    ensure(check(before, after, inputs, updated) == {"previous_sha256": old, "current_sha256": new},
           "reviewed Python interpreter change missing")
    ensure(check(after, "0" * 40, updated, updated) == {}, "unchanged interpreter refused")
    for target, previous, current in (
        ("0" * 40, inputs, updated), (after, updated, updated), (after, inputs, inputs),
        (after, inputs, updated | {"python": "0" * 64}), (after, inputs, updated | {"profile": "0" * 64}),
        (after, inputs, updated | {"simulator": "0" * 64}), (after, inputs, {"python": new}),
    ):
        try:
            check(before, target, previous, current)
        except ValueError:
            continue
        raise AssertionError("accepted unreviewed execution input change")


def _diagnostic_parser_and_client_transition() -> None:
    before, after = holdfast_pin_replay._DIAGNOSTIC_REVISIONS
    digests = holdfast_pin_replay._DIAGNOSTIC_PARSER_DIGESTS
    old = {name: pair[0] for name, pair in digests.items()}
    new = {name: pair[1] for name, pair in digests.items()}
    parser_check = holdfast_pin_replay._check_generated_parser_digests
    ensure(set(parser_check(before, after, old, new)) == {"lexer.ml", "parser.ml"},
           "reviewed diagnostic parser transition refused")
    ensure(parser_check(after, "0" * 40, new, new) == {}, "later unchanged parser refused")
    for target, left, right in (
        (after, old, new | {"lexer.ml": old["lexer.ml"]}),
        (after, old | {"parser.mli": "0" * 64}, new | {"parser.mli": "0" * 64}),
        (after, old, {"lexer.ml": new["lexer.ml"], "parser.ml": new["parser.ml"]}),
        ("0" * 40, old, new),
    ):
        try:
            parser_check(before, target, left, right)
        except ValueError:
            pass
        else:
            raise AssertionError("unreviewed or incomplete diagnostic parser transition accepted")

    base, tip = holdfast_pin_replay._PRECEDENCE_REVISIONS
    candidate = {name: pair[1] for name, pair in holdfast_pin_replay._PRECEDENCE_PARSER_DIGESTS.items()}
    ensure(set(parser_check(base, tip, new, candidate)) == {"parser.ml"}, "reviewed precedence change refused")
    for revision, previous, current in (
        ("0" * 40, new, candidate),
        (tip, new, new),
        (tip, new, candidate | {"parser.ml": "0" * 64}),
        (tip, new | {"lexer.ml": "0" * 64}, candidate | {"lexer.ml": "0" * 64}),
        (tip, new, candidate | {"parser.mli": "0" * 64}),
    ):
        try:
            parser_check(base, revision, previous, current)
        except ValueError:
            pass
        else:
            raise AssertionError("unreviewed precedence transition accepted")

    source, destination = holdfast_pin_replay._LOOP_REVISIONS
    outputs = {name: pair[1] for name, pair in holdfast_pin_replay._LOOP_PARSER_DIGESTS.items()}
    ensure(set(parser_check(source, destination, candidate, outputs)) == {"lexer.ml", "parser.ml", "parser.mli"},
           "reviewed parser and token interface changes refused")
    for name in outputs:
        for revision, previous, current in (
            ("0" * 40, candidate, outputs),
            (destination, candidate, outputs | {name: candidate[name]}),
            (destination, candidate | {name: "0" * 64}, outputs),
        ):
            try:
                parser_check(source, revision, previous, current)
            except ValueError:
                continue
            raise AssertionError(f"accepted unreviewed parser transition for {name}")

    base, tip = holdfast_pin_replay._NAMED_REVISIONS
    named = {name: pair[1] for name, pair in holdfast_pin_replay._NAMED_PARSER_DIGESTS.items()}
    ensure(set(parser_check(base, tip, outputs, named)) == {"parser.ml"}, "named predicate transition refused")
    for revision, changed in (("0" * 40, named), (tip, outputs),
                              *((tip, named | {key: "0" * 64}) for key in named)):
        try:
            parser_check(base, revision, outputs, changed)
        except ValueError:
            continue
        raise AssertionError("accepted unreviewed named predicate transition")

    base, tip = holdfast_pin_replay._INDEXED_REVISIONS
    indexed = {name: pair[1] for name, pair in holdfast_pin_replay._INDEXED_PARSER_DIGESTS.items()}
    ensure(set(parser_check(base, tip, named, indexed)) == {"parser.ml"}, "indexed lending transition refused")
    for revision, old, changed in (("0" * 40, named, indexed), (tip, named, named),
                                   *((tip, named | {key: "0" * 64}, indexed) for key in named),
                                   *((tip, named, indexed | {key: "0" * 64}) for key in named)):
        try:
            parser_check(base, revision, old, changed)
        except ValueError:
            continue
        raise AssertionError("accepted unreviewed indexed lending parser transition")

    base, tip = holdfast_handoff_census.HANDOFF_REVISION, holdfast_handoff_census.SCHEDULE_REVISION
    scheduled = {name: pair[1] for name, pair in holdfast_pin_replay._SCHEDULE_PARSER_DIGESTS.items()}
    ensure(set(parser_check(base, tip, indexed, scheduled)) == {"lexer.ml"}, "reviewed lexer update refused")
    for revision, old, changed in (("0" * 40, indexed, scheduled), (tip, indexed, indexed),
                                   *((tip, indexed | {key: "0" * 64}, scheduled) for key in indexed),
                                   *((tip, indexed, scheduled | {key: "0" * 64}) for key in indexed)):
        try:
            parser_check(base, revision, old, changed)
        except ValueError:
            continue
        raise AssertionError("accepted unreviewed lexer or parser change")

    path = holdfast_pin_replay._DIAGNOSTIC_ELABORATOR_PATH
    old_digest, new_digest = holdfast_pin_replay._DIAGNOSTIC_ELABORATOR_DIGESTS
    old_closure = dict.fromkeys(holdfast_pin_replay._Q25BB_CLIENT_CLOSURE, "0" * 64)
    old_closure[path] = old_digest
    new_closure = old_closure | {path: new_digest}
    closure_check = holdfast_pin_replay._check_q25bb_client_closure
    ensure(closure_check(before, after, old_closure, new_closure)
           == {path: {"previous_sha256": old_digest, "current_sha256": new_digest}},
           "reviewed diagnostic helper transition refused")
    ensure(closure_check(after, "0" * 40, new_closure, new_closure) == {}, "later unchanged closure refused")
    for target, candidate in (
        (after, old_closure),
        (after, new_closure | {holdfast_pin_replay._Q25BB_CLIENT_CLOSURE[0]: "1" * 64}),
        ("0" * 40, new_closure),
    ):
        try:
            closure_check(before, target, old_closure, candidate)
        except ValueError:
            pass
        else:
            raise AssertionError("unreviewed client helper transition accepted")


def _focused_modules_once() -> None:
    count = holdfast_pin_replay._focused_counts
    packet = ("test_packet", 3, "ok test_packet_entry: 1 case(s)\nok test_packet_core: 2 case(s)\n")
    ensure(count([packet]) == {"test_packet_entry": 1, "test_packet_core": 2}, "selector hid module counts")
    for unexpected in [
        ("test_packet_core", 2, "ok test_packet_core: 2 case(s)\n"),
        ("test_other", 1, "ok test_unrelated: 1 case(s)\n"),
        ("test_other", 2, "ok test_other: 1 case(s)\n"),
        ("test_other", 0, ""),
    ]:
        try:
            count([packet, unexpected])
        except ValueError:
            continue
        raise AssertionError(f"accepted duplicate or inconsistent test summary {unexpected}")


def _compiler_session_transition() -> None:
    before, after = holdfast_pin_replay._SESSION_REVISIONS
    helpers = holdfast_pin_replay._SESSION_HELPERS
    previous = dict.fromkeys(holdfast_pin_replay._Q25BB_CLIENT_CLOSURE, "0" * 64) | helpers
    current = previous | {path: holdfast_handoff_census.SESSION_SOURCES[path] for path in helpers}
    compare = holdfast_pin_replay._check_q25bb_client_closure
    ensure(compare(before, after, previous, current) == {
        path: {"previous_sha256": previous[path], "current_sha256": current[path]} for path in helpers
    }, "compiler session transition must record both helpers")
    for old, new, target in (
        (previous, current, "0" * 40),
        (previous, current | {holdfast_pin_replay._Q25BB_COPY_TRIAL: "1" * 64}, after),
        *((previous, current | {path: previous[path]}, after) for path in helpers),
        *((previous | {path: "1" * 64}, current, after) for path in helpers),
    ):
        try:
            compare(before, target, old, new)
        except ValueError:
            continue
        raise AssertionError("unreviewed compiler session closure accepted")


def _inspection_transition() -> None:
    before, after = holdfast_handoff_census.OWNER_REVISION, holdfast_handoff_census.INSPECTION_REVISION
    helpers = ("tools/toolchain/__init__.py", holdfast_pin_replay._Q25BB_HASHING_PATH)
    previous = dict.fromkeys(holdfast_pin_replay._Q25BB_CLIENT_CLOSURE, "0" * 64)
    previous.update({path: holdfast_handoff_census.OWNER_SOURCES[path] for path in helpers})
    current = previous | {path: holdfast_handoff_census.INSPECTION_SOURCES[path] for path in helpers}
    compare = holdfast_pin_replay._check_q25bb_client_closure
    ensure(compare(before, after, previous, current) == {
        path: {"previous_sha256": previous[path], "current_sha256": current[path]} for path in helpers
    }, "inspection transition must record both helpers")
    for old, new, target in (
        (previous, current, "0" * 40),
        (previous, previous, after),
        (previous, current | {holdfast_pin_replay._Q25BB_COPY_TRIAL: "1" * 64}, after),
        *((previous, current | {path: previous[path]}, after) for path in helpers),
        *((previous | {path: "1" * 64}, current, after) for path in helpers),
    ):
        try:
            compare(before, target, old, new)
        except ValueError:
            continue
        raise AssertionError("unreviewed inspection closure accepted")


def _freehold_transition() -> None:
    before, after = holdfast_pin_replay._FREEHOLD_REVISIONS
    digests = holdfast_pin_replay._FREEHOLD_DIGESTS
    old = {key: pair[0] for key, pair in digests.items()}
    new = {key: pair[1] for key, pair in digests.items()}
    compare = holdfast_pin_replay._check_effect_syntax_digests
    ensure(len(compare(before, after, old, new)) == len(digests), "FreeHold source transition refused")
    path = holdfast_pin_replay._Q25BB_COPY_TRIAL
    old_digest, new_digest = holdfast_pin_replay._Q25BB_RENAME_DIGESTS
    previous = dict.fromkeys(holdfast_pin_replay._Q25BB_CLIENT_CLOSURE, "0" * 64) | {path: old_digest}
    current = previous | {path: new_digest}
    closure = holdfast_pin_replay._check_q25bb_client_closure
    ensure(set(closure(before, after, previous, current)) == {path}, "copy trial rename refused")
    retained = HOLDFAST_FIXTURES / "q25bb-ad7cbdb-20261212"
    prior = json.loads(read_record(retained / "holdfast-qualification.json"))
    candidate = deepcopy(prior)
    laws = holdfast_pin_replay._FREEHOLD_LAWS_SHA256
    binding = candidate["source_example"]["live_id_binding"]
    binding["laws_sha256"] = laws
    check_laws = holdfast_pin_replay._check_copy_live_id_laws
    check_laws(before, after, prior, candidate, laws)
    binding["binding_sha256"] = "0" * 64
    for substitution in (
        lambda: compare(before, after, old, new | {"lowered_c_sha256": "0" * 64}),
        lambda: closure(before, after, previous, current | {path: "0" * 64}),
        lambda: check_laws(before, after, prior, candidate, laws),
    ):
        try:
            substitution()
        except ValueError:
            pass
        else:
            raise AssertionError("unreviewed FreeHold transition accepted")


def _reviewed_q25bb_adapter_transition() -> None:
    _check_adapter_transition(holdfast_pin_replay._DIAGNOSTIC_REVISIONS,
                              holdfast_pin_replay._Q25BB_ADAPTER_CHANGES, "q25bb-483efb3-20261205")
    _check_adapter_transition(
        holdfast_pin_replay._PACKET_SUCCESS_REVISIONS,
        holdfast_pin_replay._Q25BB_SUCCESS_PIN_ADAPTER_CHANGES, "q25bb-5a30781-20261221",
    )


def _check_adapter_transition(
    revisions: tuple[str, str], changes: dict[str, tuple[str | int, str | int]], bundle: str,
) -> None:
    before, after = revisions
    retained = HOLDFAST_FIXTURES / bundle
    previous = json.loads(read_record(retained / "holdfast-qualification.json"))
    candidate = deepcopy(previous)
    for name, (_, new) in changes.items():
        if name == "adapter_sha256":
            candidate["frozen_c_client"][name] = new
            candidate["revised_adapter_target_replay"][name] = new
        elif "assembly_" in name:
            candidate["frozen_c_client"]["compcert"][name] = new
            candidate["revised_adapter_target_replay"][name] = new
        elif name == "lowered_c_bytes":
            candidate["measurements"][name] = new
        else:
            candidate["source_example"]["lowered_receipt"][name] = new
    check = holdfast_pin_replay._check_q25bb_adapter_outputs
    ensure(check(before, after, previous, candidate)
           == {name: {"previous": a, "current": b} for name, (a, b) in changes.items()},
           "reviewed adapter transition refused")
    ensure(check(after, "0" * 40, candidate, candidate) == {}, "unchanged later adapted output refused")
    for label in ("wrong_revision", "stale_outputs", "assembly", "footprint", "source"):
        target = after
        damaged = deepcopy(candidate)
        if label == "wrong_revision":
            target = "0" * 40
        elif label == "stale_outputs":
            damaged = deepcopy(previous)
        elif label == "assembly":
            damaged["frozen_c_client"]["compcert"]["assembly_sha256"] = "0" * 64
        elif label == "footprint":
            damaged["revised_adapter_target_replay"]["footprint_controls"]["positive"]["passed"] = False
        else:
            damaged["source_example"]["gallina_sha256"] = "0" * 64
        try:
            check(before, target, previous, damaged)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unreviewed adapter transition accepted: {label}")


def _copy_live_id_law_transition() -> None:
    before, after = holdfast_pin_replay._GUARDED_QUANTIFIER_REVISIONS
    retained = HOLDFAST_FIXTURES / "q25bb-3969cf3-20261204"
    prior = json.loads(read_record(retained / "holdfast-qualification.json"))
    new = deepcopy(prior)
    binding = deepcopy(holdfast_pin_replay._LIVE_ID_BINDING)
    new["source_example"]["live_id_binding"] = binding
    new["rocq_laws_theorems"][2:2] = holdfast_pin_replay._LIVE_ID_LAWS
    fp = new["revised_adapter_target_replay"]["footprint_controls"]
    fp["positive"]["checks"] += [
        "wrapped_duplicate_refused_without_caller_reads_or_ring_changes",
        "retired_id_reused_with_stale_metadata_outside_live_interval",
    ]
    fp["positive"]["footprint_c_sha256"] = "bf1f627e0c8109a44c9f1a431c348208a2166d00e2b954e2de6784e4f69aad90"
    for name, code in (("scan_only_oldest_live_id", 27), ("scan_all_physical_slots", 28)):
        fp["negative_controls"][name] = {
            "caught": True, "expected_exit": code, "observed_o0": code, "observed_o2": code,
        }
    check = holdfast_pin_replay._check_copy_live_id_laws
    sha = cast(str, binding["laws_sha256"])
    check(before, after, prior, new, sha)
    check(after, "0" * 40, new, new, sha)
    for change in ("law", "binding", "control", "source"):
        candidate = deepcopy(new)
        candidate_sha = sha
        if change == "law":
            candidate["rocq_laws_theorems"].pop(2)
        elif change == "binding":
            candidate["source_example"]["live_id_binding"]["rocq_replayed"] = False
        elif change == "control":
            candidate["revised_adapter_target_replay"]["footprint_controls"]["negative_controls"].pop(
                "scan_only_oldest_live_id"
            )
        else:
            candidate_sha = "0" * 64
        try:
            check(before, after, prior, candidate, candidate_sha)
        except ValueError:
            pass
        else:
            raise AssertionError(f"copy live-ID {change} substitution accepted")


def _protected_executable() -> None:
    check = holdfast_pin_cli._check_protected_code
    check("a" * 64, "a" * 64)
    for history, package in ((None, None), ("", ""), ("f" * 64, "b" * 64), ("a" * 64, None)):
        try:
            check(history, package)
        except ValueError as error:
            ensure("fixed package" in str(error), str(error))
        else:
            raise AssertionError("protected history accepted missing or different package bytes")


def _refuse_stream_changes(route: dict[str, Any], verification: dict[str, Any]) -> None:
    """Rehashed summaries must agree with the independently generated packet and copy histories."""
    from vos import holdfast_native_ir

    manifest = _ROOT / holdfast_pin.EVIDENCE_REL / route["native_execution"]["path"]
    original = json.loads(read_record(manifest.parent / "verification.json"))
    fields = ["packet_stream", "history_sha256", "closed_views", "tail_comparisons"]
    if holdfast_handoff_census.requires_packet_verdict(route["revision"]):
        fields.extend(("interleaved", "authority", "arena_accesses_sha256", "trace_sha256"))
    with tempfile.TemporaryDirectory() as tmp:
        for field in fields:
            altered = deepcopy(original)
            execution = altered["development_execution"]
            if field == "packet_stream":
                del execution[field]
            elif field in ("interleaved", "authority"):
                del execution["copy_service"][field]
            elif field in ("arena_accesses_sha256", "trace_sha256"):
                case = "interleaved" if field == "arena_accesses_sha256" else "authority"
                execution["copy_service"][case][field] = "0" * 64
            elif field == "history_sha256":
                execution["packet_stream"][field] = "0" * 64
            else:
                execution["packet_stream"][field] -= 1
            bundle = _write_bundle(Path(tmp), field, {"verification.json": altered})
            try:
                holdfast_native_ir.verify_retained_execution(
                    _ROOT, Path(tmp) / bundle["path"], bundle["sha256"], verification=verification,
                )
            except ValueError as error:
                ensure("execution coverage" in str(error), str(error))
            else:
                raise AssertionError(f"accepted a rehashed execution with changed {field}")


def _route_selection_and_joined_readiness() -> None:
    pin = holdfast_pin.load_pin(_ROOT)
    route = holdfast_pin.route_replays(_ROOT, pin)
    if route is None:
        # A future newly pinned checkout can still be awaiting its supplementary replays.
        return
    incomplete = deepcopy(pin)
    del incomplete["route_replays"]["native_execution"]
    try:
        holdfast_pin.route_replays(_ROOT, incomplete)
    except ValueError as error:
        ensure("native execution" in str(error), str(error))
    else:
        raise AssertionError("selected supplementary receipts without execution evidence")
    for kind in ("packet_package", "native_ir", "native_execution"):
        wrong = deepcopy(pin)
        wrong["route_replays"][kind]["sha256"] = "0" * 64
        try:
            holdfast_pin.route_replays(_ROOT, wrong)
        except ValueError as error:
            ensure(kind in str(error), str(error))
        else:
            raise AssertionError(f"wrong {kind} manifest accepted")
    with patch("sys.stdout", new_callable=StringIO) as out:
        rc = holdfast_pin_cli.main(["readiness", "--json"])
    ensure(rc == 0, "joined readiness command failed")
    scorecard = json.loads(out.getvalue())
    ensure(scorecard["primetime_ready"] is False, "offline route receipts cannot admit production")
    ensure(scorecard["q35_machine_inputs"]["production_qualified"] is False,
           "retained Q35 inputs cannot qualify production")
    joined = scorecard["development_route"]
    if route["revision"] == pin["revision"]:
        ensure(joined["status"] == "matched", "current route receipts were not independently checked")
        if holdfast_handoff_census.requires_packet_instance(pin["revision"]):
            ensure({"q25ba_protected_histories_match_fixed_package", "q25dd_service_control_flow_proof",
                    "q25ba_clight_instance_operations"} <= set(scorecard["ready_locally"]),
                   "instance, service and protected code checks must all join")
        if holdfast_handoff_census.requires_packet_execution(pin["revision"]):
            proof = joined["native_ir"]
            executed = joined["native_execution"]
            if holdfast_handoff_census.requires_packet_sentry(pin["revision"]):
                if holdfast_handoff_census.requires_packet_roundtrip(pin["revision"]):
                    ensure({"q25dd_optimizer_translation", "q25ba_packet_encoding_comparison"}
                           <= set(scorecard["ready_locally"]), "missing optimizer or instruction table comparison")
                if holdfast_handoff_census.requires_packet_handoff(pin["revision"]):
                    if holdfast_handoff_census.requires_packet_schedule(pin["revision"]):
                        ensure({"q25dd_successive_packets", "q25dd_caller_saves_and_reuse"}
                               <= set(scorecard["ready_locally"]), "missing stream or incremental proof checks")
                        stream = executed["packet_stream"]
                        ensure(stream["accepted"] == stream["closed_views"] > stream["empty_views"] > 0
                               and stream["refused"] > 0 and stream["tail_comparisons"] > 0,
                               "missing view, prefix or refusal checks")
                        _refuse_stream_changes(route, proof)
                    if holdfast_handoff_census.requires_packet_verdict(pin["revision"]):
                        ensure({"q25dd_native_call_routes", "q25dd_provider_reuse", "q25dd_interleaved_copy_requests",
                                "q25dd_copy_span_authority"} <= set(scorecard["ready_locally"]),
                               "missing call route, reuse or copy checks")
                        service = executed["copy_service"]
                        counts = service["interleaved"]["counts"]
                        ensure(counts["Submit.accepted"] == counts["Take.accepted"] > 2 * 64
                               and counts["Submit.refused"] > 0 and counts["Take.refused"] > 0
                               and all(service["authority"]["refusals"][name] > 0 for name in ("Submit", "Take")),
                               "missing copy reuse or refusal histories")
                    ensure({"q25dd_native_placement_and_work_bounds", "q25ba_translated_sail_trace_digests"}
                           <= set(scorecard["ready_locally"]), "missing allocation or translated Sail comparisons")
                    package = joined["packet_package"]
                    ensure(package["translated_sail_rerun"] is False, "offline review cannot execute Sail")
                    bases = {hex(base) for base in package["checked_code_bases"]}
                    cases = package["translated_sail"]["cases"]
                    ensure(cases and all(set(case["traces_sha256"]) == bases for case in cases.values()),
                           "translated execution must cover every placement")
                ensure("q25dd_guarded_entry_and_erasure" in scorecard["ready_locally"],
                       "missing guarded native replay")
                for client in ("packet", "service"):
                    ensure(proof[f"{client}_frame_theorems"] > 0 and len(proof[f"{client}_annotated_sha256"]) == 64,
                           f"missing annotated {client} proof input")
            ensure({"q25dd_client_frame_certificates", "q25dd_ordered_packet_and_service_accesses",
                    "q25dd_helper_byte_histories"} <= set(scorecard["ready_locally"]),
                   "frame and ordered access checks must join the active receipts")
            ensure(proof["packet_ordered_accesses"]["packet_memory_sha256"] == executed["packet_memory_sha256"],
                   "packet proof and interpreted memory disagree")
            for label in ("frozen", "controls"):
                trial = executed["copy_trial"][label]
                observed = proof["service_ordered_accesses"][label]
                ensure(observed["calls"] == sum(trial["counts"].values()) and all(
                    trial[key] == observed[key] for key in ("cases_sha256", "arena_accesses", "arena_accesses_sha256")
                ), f"extracted service differs from the interpreted {label} trial")
        ensure(joined["packet_package"]["exact_elf_cas_replayed"] is False,
               "offline metadata cannot claim a new ELF/CAS replay")
        ensure(joined["native_ir"]["raw_ir_rechecked"] is False,
               "offline metadata cannot claim a raw IR replay")
        ensure(joined["native_execution"]["retained_execution_checked"] is True
               and joined["native_execution"]["raw_ir_rechecked"] is False
               and "q25dd_retained_execution" in scorecard["ready_locally"],
               "offline readiness must check the execution receipt without claiming to run the IR")
    else:
        ensure(joined == {"status": "refresh_required", "previous_revision": route["revision"]},
               "stale route receipts must not receive current credit")


def _packet_checksum_requires_checked_program_and_claims() -> None:
    program = {"seed": 90, "start": 0, "limit": 4, "payload_offset": 4}
    claims = {
        "core_theorems": [
            "authored_checksum_matches_reference",
            "authored_checksum_reads_payload_prefix",
            "authored_checksum_reads_present_bytes",
            "authored_checksum_case_controls",
        ],
        "binding_theorems": ["binding_checksum_matches_reference", "binding_checksum_reads_present_bytes"],
    }
    extract = holdfast_pin_replay._packet_checksum_program
    legacy_claims = {"core_theorems": [], "binding_theorems": []}
    ensure(extract({}, legacy_claims) is None, "legacy source-core reports omit the checksum program")
    ensure(extract({"checksum_program": program}, claims) == program, "checked program must be retained")
    for core, audited in (
        ({}, claims),
        ({"checksum_program": {**program, "seed": False}}, claims),
        ({"checksum_program": program}, claims | {"binding_theorems": claims["binding_theorems"][:1]}),
    ):
        try:
            extract(core, audited)
        except ValueError as error:
            ensure("packet checksum program" in str(error), str(error))
        else:
            raise AssertionError("accepted incomplete checksum evidence")


def _packet_package_binds_active_q25ba_report() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-hf-package-") as td:
        root = Path(td)
        protected = root / "protected"
        (protected / "compiler").mkdir(parents=True)
        config = b"test configuration"
        (root / "configuration.json").write_bytes(config)
        call_layout = root / holdfast_pin_cli.composition_packet.CALL_LAYOUT_REL
        call_layout.parent.mkdir()
        call_layout.write_bytes((_ROOT / holdfast_pin_cli.composition_packet.CALL_LAYOUT_REL).read_bytes())
        revision = "a" * 40
        report: dict[str, Any] = {
            "producer_revision": revision,
            "producers": {"configuration": {"sha256": hashlib.sha256(config).hexdigest()}},
            "cases": {},
        }
        for name, field in (("packet_component.c", "component_sha256"),
                            ("compiler/packet_component.i", "preprocessed_sha256"),
                            ("compiler/packet_component.s", "component_assembly_sha256")):
            data = name.encode()
            (protected / name).write_bytes(data)
            report[field] = hashlib.sha256(data).hexdigest()
        report_raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        report_sha = hashlib.sha256(report_raw).hexdigest()
        report_path = protected / "report.json"
        report_path.write_bytes(report_raw)
        ev_root = root / holdfast_pin.EVIDENCE_REL
        baseline = _write_bundle(ev_root, "full", {
            "comparison.json": {"producer_revision": revision},
            "handoff-verify.json": {
                "status": "matched", "git_revision": revision, "protected_entry": {"report_sha256": report_sha},
            },
            "protected-entry-report.json": report,
        })
        active = "b" * 40
        reused = _write_bundle(ev_root, "reused", {"comparison.json": {
            "producer_revision": active, "replay_mode": "reused", "reused_from": {**baseline, "revision": revision},
        }})
        (root / "tools").mkdir()
        holdfast_pin.write_pin(root, {
            "schema": holdfast_pin.SCHEMA, "revision": active, "replays": {"q25ba": reused},
        })
        args = ["packet-package", "--active-q25ba", "--protected-dir", "protected",
                "--configuration", "configuration.json", "--json"]
        with (
            patch.object(holdfast_pin_cli, "find_root", return_value=root),
            patch.object(holdfast_pin_cli.holdfast_packet_entry, "replay") as replay,
            patch.object(holdfast_pin_cli.composition_packet, "extract_protected_stream",
                         return_value=("packet stream", report)) as extract,
            patch.object(holdfast_pin_cli.composition_packet, "assemble_standalone"),
            patch.object(holdfast_pin_cli.composition_packet, "export_fixed_package",
                         return_value={"rx_bytes": 4}),
            patch("sys.stdout", new_callable=StringIO) as stdout,
            patch("sys.stderr", new_callable=StringIO) as stderr,
        ):
            ensure(holdfast_pin_cli.main(args) == 0, stderr.getvalue())
            ensure(json.loads(stdout.getvalue()) == {
                "rx_bytes": 4, "protected_report_sha256": report_sha, "q25ba_pin_revision": active,
            }, stdout.getvalue())
            replay.assert_called_once_with(report_path, report_sha, revision, call_layout=call_layout.read_bytes())
            extract.assert_called_once_with(protected, expected_revision=revision, report_bytes=report_raw)
            report_path.write_bytes(report_raw + b" ")
            ensure(holdfast_pin_cli.main(args) == 1, "substituted local report was accepted")
            ensure("SHA-256 differs from the active Q25ba replay" in stderr.getvalue(), stderr.getvalue())
            replay.assert_called_once()
            report_path.write_bytes(report_raw)
            directory = root / "out/composed"
            directory.mkdir(parents=True)
            table = root / "producer-table.json"
            composed = [*args, "--compose-dir", "out/composed", "--encoding-table", str(table)]
            ensure(holdfast_pin_cli.main(composed) == 1 and "--history-dir" in stderr.getvalue(),
                   "missing translated runs must stop composition")
            ensure(holdfast_pin_cli.main([*composed, "--history-dir", str(protected)]) == 1,
                   "history directory without simulator accepted")
            extract.assert_called_once()
            simulator = root / "simulator"
            composed.extend(["--history-dir", str(protected), "--simulator", str(simulator)])
            ensure(holdfast_pin_cli.main(composed) == 1 and "--guard-dir" in stderr.getvalue(),
                   "missing guard branch ELFs must stop composition")
            extract.assert_called_once()
            guard = root / "guard-branches"
            composed.extend(["--guard-dir", str(guard)])
            with (
                patch.object(holdfast_pin_cli.composition_packet, "compose_and_verify_fixed_package",
                             side_effect=[{"rx_bytes": 4}, {"rx_bytes": 8}]),
                patch("vos.composition_packet_receipt.verify_active", return_value={"checked": True}) as verify,
            ):
                ensure(holdfast_pin_cli.main(composed) == 0, stderr.getvalue())
                checked = directory / "verification.json"
                package = directory / "packet-package.json"
                ensure(json.loads(checked.read_bytes()) == {"checked": True}, "independent check was not staged")
                ensure(json.loads(package.read_bytes())["q25ba_pin_revision"] == active, "wrong staged revision")
                ensure(verify.call_args.args[0] == root and verify.call_args.args[2] == protected,
                       "independent check used different source or protected directory")
                ensure(verify.call_args.kwargs["encoding_table"] == table, "lost the producer's encoding table")
                ensure(verify.call_args.kwargs["simulator"] == simulator
                       and verify.call_args.kwargs["guard_dir"] == guard
                       and verify.call_args.kwargs["history_dir"] == protected, "lost translated execution inputs")
                replay.assert_called_once()
                previous = package.read_bytes()
                verify.side_effect = ValueError("unmatched retired instruction")
                ensure(holdfast_pin_cli.main(composed) == 1, "failed independent packet verification was ignored")
                ensure(package.read_bytes() == previous and json.loads(checked.read_bytes()) == {"checked": True},
                       "failed verification replaced checked evidence")


def cases() -> list[Case]:
    return [
        Case("holdfast-pin-batched-object-ids", _batched_object_ids),
        Case("holdfast-pin-execution-input-transition", _execution_input_transition),
        Case("holdfast-pin-live-check-passes", _live_pin_passes),
        Case("holdfast-pin-frontend-impact", _frontend_impact),
        Case("holdfast-pin-stale-url-refused-and-repaired", _stale_url_refused_and_repaired),
        Case("holdfast-pin-manifest-digest-mismatch-refused", _manifest_digest_mismatch_refused),
        Case("holdfast-pin-manifest-json-uses-verified-bytes", _manifest_json_uses_verified_bytes),
        Case("holdfast-pin-archived-member", _archived_member),
        Case("holdfast-pin-non-acceptance-flag-refused", _non_acceptance_flag_refused),
        Case("holdfast-pin-mismatched-report-revision-refused", _mismatched_report_revision_refused),
        Case("holdfast-pin-license-change-refused", _license_change_refused_unless_acknowledged),
        Case("holdfast-pin-advance-preserves-history", _advance_pin_record_preserves_history),
        Case("holdfast-pin-generated-regions-synced-and-drift-refused", _generated_regions_synced_and_drift_refused),
        Case("holdfast-pin-publish-staged-auto-checks-and-cleans", _publish_staged_auto_checks_and_cleans_staging),
        Case("holdfast-pin-reuse-eligibility-fail-closed", _reuse_eligibility_fail_closed),
        Case("holdfast-pin-reused-bundles-checked-and-refused", _reused_bundles_checked_and_refused_on_tamper_or_chain),
        Case("holdfast-pin-cli-forwards-fresh-flag", _cli_forwards_fresh_flag),
        Case("holdfast-pin-prepared-pilot-scope", _prepared_pilot_scope),
        Case("holdfast-pin-optimized-replay-probes", _optimized_replay_probes),
        Case("holdfast-pin-local-dependencies", _local_dependencies),
        Case("holdfast-pin-effect-syntax-refuses-substitutions", _effect_syntax_replay_refuses_substitutions),
        Case("holdfast-pin-guarded-quantifier-transition", _guarded_quantifier_transition_refuses_substitutions),
        Case("holdfast-pin-diagnostic-parser-and-client-transition", _diagnostic_parser_and_client_transition),
        Case("holdfast-pin-reviewed-copy-adapter-transition", _reviewed_q25bb_adapter_transition),
        Case("holdfast-pin-copy-live-id-law-transition", _copy_live_id_law_transition),
        Case("holdfast-pin-freehold-transition", _freehold_transition),
        Case("holdfast-pin-compiler-session-transition", _compiler_session_transition),
        Case("holdfast-pin-inspection-transition", _inspection_transition),
        Case("holdfast-pin-count-focused-modules-once", _focused_modules_once),
        Case("holdfast-pin-route-selection-and-joined-readiness", _route_selection_and_joined_readiness),
        Case("holdfast-pin-packet-checksum-requires-checked-program-and-claims",
             _packet_checksum_requires_checked_program_and_claims),
        Case("holdfast-pin-protected-executable", _protected_executable),
        Case("holdfast-pin-packet-package-binds-active-q25ba-report", _packet_package_binds_active_q25ba_report),
    ]
