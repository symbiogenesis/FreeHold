# SPDX-License-Identifier: Apache-2.0
"""Small transport fixtures; no native-sized census or performance run executes."""

import gzip
import hashlib
import json
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tests.harness import Case

_BENCHMARK = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ci/census_benchmark.py"))


class CensusBenchmarkTests(unittest.TestCase):
    def test_retained_inputs_bind_complete_raw_bytes_and_native_readings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vos-census-transport-fixture-") as temporary:
            root = Path(temporary)
            bundle = root / "bundle"
            bundle.mkdir()
            raw = b'{"small_fixture":true}\n'
            query = "Print Module Fixture.\n"
            envelope = {"schema": "verifiedos-native-census-output/1", "census_schema": "verifiedos-sail-support-census/1",
                        "path": "/retained/provider/native-census.json", "bytes": len(raw),
                        "blake2b_256": hashlib.blake2b(raw, digest_size=32).hexdigest()}
            files = {"provider/native-census.json.gz": gzip.compress(raw, mtime=0),
                     "provider/receipt.json": json.dumps({"search_targets": ["Fixture"], "exit": 0, "native_exit": 0,
                         "query_completed": True, "metadata_validated": True, "native_output_validation": {"envelope": envelope}}).encode(),
                     "provider/native-query.stdout.log": json.dumps(envelope).encode(),
                     "provider/native-query.stderr.log": b"", "provider/native-search-00.stdout.log": b"Fixture.x: Prop\n",
                     "provider/native-search-00.stderr.log": b"", "provider/Search00.v": b"Search Fixture.\n",
                     "readings/reading-targets.json": b'[["module","Fixture"]]',
                     "readings/receipt.json": json.dumps({"commands": [{"kind": "module", "target": "Fixture", "exit": 0,
                         "source_sha256_after": hashlib.sha256(query.encode()).hexdigest()}]}).encode(),
                     "readings/Reading000.v": query.encode(), "readings/Reading000.stderr.log": b"",
                     "readings/Reading000.stdout.log": b"Module Fixture := Struct End\n"}
            records: dict[str, dict[str, object]] = {}
            for name, content in files.items():
                path = bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                expanded = raw if name.endswith(".gz") else content
                records[name] = {"path": name, "encoding": "gzip" if name.endswith(".gz") else "identity",
                                 "bytes": len(expanded), "sha256": hashlib.sha256(expanded).hexdigest()}
                if name.endswith(".gz"):
                    records[name].update(stored_bytes=len(content), stored_sha256=hashlib.sha256(content).hexdigest())
            manifest = bundle / "manifest.json"
            manifest.write_text(json.dumps({"files": records}), encoding="utf-8")
            specification = {"manifest": "bundle/manifest.json", "raw": "provider/native-census.json.gz",
                             "provider": "provider", "readings": "readings"}
            scratch = root / "expanded"
            scratch.mkdir()
            prepared = _BENCHMARK["prepare_dataset"](root, specification, ["Fixture"], scratch)
            self.assertEqual(Path(prepared["raw"]).read_bytes(), raw)
            self.assertEqual(prepared["roots"], ["Fixture"])
            self.assertEqual(prepared["readings"], {"module:Fixture": "Module Fixture := Struct End\n"})
            self.assertEqual(len(prepared["input_hashes"]), len(files) + 1)
            # Authenticated stored bytes still require every gzip trailer and the
            # original expanded identity; a matching manifest cannot hide damage.
            corrupted = files["provider/native-census.json.gz"][:-1] + b"\xff"
            (bundle / "provider/native-census.json.gz").write_bytes(corrupted)
            records["provider/native-census.json.gz"]["stored_sha256"] = hashlib.sha256(corrupted).hexdigest()
            manifest.write_text(json.dumps({"files": records}), encoding="utf-8")
            second = root / "corrupt-expanded"
            second.mkdir()
            with self.assertRaises((ValueError, OSError, EOFError)):
                _BENCHMARK["prepare_dataset"](root, specification, ["Fixture"], second)

    def test_benchmark_helpers_keep_diagnostic_order_and_refuse_duplicates_and_escape(self) -> None:
        self.assertNotEqual(_BENCHMARK["value_digest"]({"first": "a", "second": "b"}),
                            _BENCHMARK["value_digest"]({"second": "b", "first": "a"}))
        with self.assertRaisesRegex(ValueError, "duplicate native JSON key"):
            json.loads('{"key":0,"key":1}', object_pairs_hook=_BENCHMARK["unique"])
        with (tempfile.TemporaryDirectory(prefix="vos-census-path-fixture-") as temporary,
              self.assertRaisesRegex(ValueError, "escapes")):
            _BENCHMARK["relative"](Path(temporary), "../elsewhere")
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "false"}), patch("sys.argv", ["census_benchmark.py", "--output", "unused"]):
            with self.assertRaises(SystemExit) as refusal:
                _BENCHMARK["main"]()
            self.assertEqual(refusal.exception.code, 2)

    def test_sampled_worker_must_finish_both_datasets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vos-profile-fixture-") as temporary:
            root = Path(temporary)
            prepared = root / "inputs.json"
            prepared.write_bytes(b"{}")
            expected = _BENCHMARK["digest"](prepared)
            checkpoint = {"prepared_sha256": expected, "phase": "finished", "status": "complete",
                          "decisions": {"support": "test-support", "controls": "test-controls"}}

            def simulate(command: list[str], *, check: bool, timeout: int) -> subprocess.CompletedProcess[str]:
                self.assertEqual(command[1:7], ["-m", "profiling.sampling", "run", "--subprocesses", "--collapsed", "-o"])
                self.assertEqual(command[-6:-2], ["--worker-tools", str(root / "tools"), "--prepared", str(prepared)])
                self.assertEqual(timeout, 10)
                Path(command[7]).write_bytes(b"fixture 1\n")
                Path(command[-1]).write_text(json.dumps(checkpoint), encoding="utf-8")
                return subprocess.CompletedProcess(command, 0)

            profile = _BENCHMARK["profile_candidate"]
            with patch("subprocess.run", side_effect=simulate):
                result = profile(root / "tools", prepared, root / "good.json", 10)
                self.assertEqual(result["stacks_sha256"], _BENCHMARK["digest"](root / "good.stacks"))
                with self.assertRaisesRegex(ValueError, "fresh"):
                    profile(root / "tools", prepared, root / "good.json", 10)
                for key, bad in (("status", "refused"), ("phase", "running"), ("prepared_sha256", "other"),
                                 ("decisions", {"support": "test-support"})):
                    with patch.dict(checkpoint, {key: bad}), self.assertRaisesRegex(ValueError, "did not complete"):
                        profile(root / "tools", prepared, root / f"{key}.json", 10)

    def test_profile_selection_requires_controls_and_skips_timing(self) -> None:
        compare = _BENCHMARK["compare"]
        paired = _BENCHMARK["paired_benchmark"]
        prepare = Mock(return_value={"raw_bytes": 2, "input_hashes": {}})
        profile = Mock(return_value={"command": ["fixture"]})
        pairs = Mock(side_effect=AssertionError("unexpected paired run"))
        with (tempfile.TemporaryDirectory(prefix="vos-profile-selection-") as temporary,
              patch.object(paired, "validate_base", return_value="candidate"),
              patch.object(paired, "require_clean_checkout"), patch.object(paired, "verify_unchanged_checkout"),
              patch.dict(compare.__globals__, prepare_dataset=prepare, profile_candidate=profile, run_pairs=pairs),
              patch("platform.platform", return_value="fixture"),
              patch("subprocess.run", side_effect=AssertionError("unexpected subprocess"))):
            root = Path(temporary)
            recipe = root / "tools/opam/sail-support-qualification.json"
            recipe.parent.mkdir(parents=True)
            recipe.write_bytes(b'{"support_modules":[]}')
            descriptor = root / "selection.json"
            output = root / "report.json"
            spec = {"schema": "verifiedos-census-benchmark-inputs/1", "support": {"fixture": True}, "controls": None}
            descriptor.write_text(json.dumps(spec), encoding="utf-8")
            self.assertEqual(compare(root, "base", descriptor, output, 10, profile=True), 1)
            self.assertIn("requires complete", json.loads(output.read_bytes())["refusal"]["message"])
            prepare.assert_not_called()
            profile.assert_not_called()
            descriptor.write_text(json.dumps({**spec, "controls": {"fixture": True}}), encoding="utf-8")
            self.assertEqual(compare(root, "base", descriptor, output, 10, profile=True), 0)
            report = json.loads(output.read_bytes())
            self.assertEqual(report["status"], "profiled")
            self.assertEqual(set(report["input_hashes"]), {"support", "controls"})
            self.assertTrue(report.keys().isdisjoint({"samples", "median_seconds", "decisions_identical"}))
            profile.assert_called_once()
            pairs.assert_not_called()


def cases() -> list[Case]:
    tests = CensusBenchmarkTests()
    return [Case("retained-census-transport-binds-raw-native-reading-identities", tests.test_retained_inputs_bind_complete_raw_bytes_and_native_readings),
            Case("census-profile-requires-worker-completion", tests.test_sampled_worker_must_finish_both_datasets),
            Case("census-profile-requires-controls-without-paired-timings", tests.test_profile_selection_requires_controls_and_skips_timing),
            Case("census-comparison-keeps-order-and-refuses-duplicate-escape-local-run", tests.test_benchmark_helpers_keep_diagnostic_order_and_refuse_duplicates_and_escape)]
