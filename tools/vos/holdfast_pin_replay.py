# SPDX-License-Identifier: Apache-2.0
"""Parameterized native Q35, Q25ba, and Q25bb replay engine for HoldFast pin updates."""

import gzip
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from typing import Any, Final, cast

from filelock import FileLock

from ci import sail_emitter_qualification as emitter
from vos import (
    asm,
    compiler_diff,
    copy_envelope,
    copy_package,
    copy_q25bb_client,
    copy_target,
    holdfast_copy,
    holdfast_footprint,
    holdfast_frontend,
    holdfast_handoff_census,
    holdfast_packet_entry,
    holdfast_pilot,
    holdfast_pin,
    holdfast_pool,
    holdfast_q25ba,
    holdfast_q35,
    holdfast_readiness,
    holdfast_stage,
    image,
    proofenv,
    retained_evidence,
    rocqterm,
    trace,
)

DEFAULT_COMPILER: Final = Path(holdfast_pin.DEFAULT_REPLAY_COMPILER)
_Q39_SWITCH: Final = "q39-opam-root/verifiedos-contained-compiler-9.3.0-ocaml-4.14.4"
DEFAULT_SIMULATOR_BUILD: Final = Path("/root/build/q25b-simulator-1125/build")
DEFAULT_SIMULATOR: Final = DEFAULT_SIMULATOR_BUILD / "c_emulator/sail_riscv_sim"
DEFAULT_MENHIR_CACHE: Final = Path("/root/build/holdfast-menhir-fork")
DEFAULT_AARCH64_CC: Final = "/usr/bin/aarch64-linux-gnu-gcc-15"
DEFAULT_LANE: Final = Path("/root/build/holdfast-pin-update")

_Q35_CALLER_BUNDLE: Final = "holdfast-q35-db9179c-20261202"
_Q35_CALLER_MANIFEST_SHA: Final = "b21a457291162450c68d167ff49738b271ab6bb3e697d1a72d737a1729eaee21"
_Q35_EMULATOR_BUNDLE: Final = "holdfast-q35-9cdf5ce-20261129"
_Q35_EMULATOR_MANIFEST_SHA: Final = "1d22a1a2382f7ee6a0b9e697473ace5eefcd495a496e65d4de02c59baa39c1fa"
_Q35_PAIR_BUNDLE: Final = "q35p-holdfast-emulator-refresh-20261125"
_COMPILER_BACKED_ENTRY_AUDIT: Final = "b11c541e2778a47d2385451c394419c5bdde4473"
_GENERATED_PARSER_ML_DIGESTS: Final = (
    "6b8db10460191e78f70f96faff20944172038bcd8bf7dd52a3de85d93c4f430a",
    "54a4aead3db95cc8f4e30c5288ceacbbedad81700b22ff5c8260cb43506a6296",
)
_EFFECT_SYNTAX_REVISIONS: Final = (
    "d781e97e8e7571f08ae4be7e80ac9689eaca19a3",
    "3ad4cb88de59b5bf0773cba2786f9d3c30974c18",
)
# Canonical effect syntax changes source locations embedded in the proof output,
# the source digest embedded in generated C, and the Menhir token inventory.
_EFFECT_SYNTAX_DIGESTS: Final = {
    "source_sha256": (
        "f8e20690842d98237d97faea8d0e1cce1a24e4019c17489f28eb3848dcf12d3f",
        "72868ddd4fa808d69261b3591f5995eca9e0dcdff48a95d5e88793ea97c6de3e",
    ),
    "lowered_c_sha256": (
        "154f8734efb41ce8f3489bb680bfd4e010e1dd68c163716cb24829f83e65542f",
        "a5fbcd76f0438ba7051022bc52ee400bf2d2b29dab12535e388a1237c5c7d1d9",
    ),
    "gallina_sha256": (
        "a1bac50c9ce06b0463600f8d66a130d388cf325ce89ca699a88cffc741be5984",
        "2f66806949bf37b6ebcce2c95108fbca3643606ee1349f2841e8435d071bf55f",
    ),
    "statements_sha256": (
        "453c14b34b2569798cc729db2c4fe5f92f84dbc6f9304d122338527ec1cf3535",
        "edd7f8fd9a0b93e1fcc237b7390c9597455d7fe015491aaa57f444c58611286c",
    ),
    "FirstSlice.assumptions.log": (
        "c5f566e0311a6c56628353c1ac514a0a389c55297e17d0bb74176b95d314fc1c",
        "5862690bb89c1b439ba12a11ab17a9c76f8169968844e03799f3cd837e69ee77",
    ),
    "lexer.ml": (
        "aae3b029c116466ca4a2a97fc61aa7eb66cd39dc6b134bac13b65b58909a6e95",
        "1833298679b9a26537a1886e6d691748c6a9aa26aed52a65cb56bfbdef52c05b",
    ),
    "parser.ml": (
        "54a4aead3db95cc8f4e30c5288ceacbbedad81700b22ff5c8260cb43506a6296",
        "acc87e902a8ea1c8869bbf1fbeaed88ab69d68c47ac6fe65e51b0a2c9a716938",
    ),
    "parser.mli": (
        "ea927307a016d04856b56855b9e898afc4810b3a392f8646fef2d15af6cb2c29",
        "b186d77c5cfeab6a16dcaa5980fd6dfcaba3e45f449499a270f602ff3d274f2f",
    ),
    "copy_service.source_sha256": (
        "450d978c1cbcb25ac9f9997fed9e85a34c1c2ca7ba88b0010c0680602371d740",
        "895303801ffe7d8cd6f156868dfb6b1c95ad6e5143a51561d041c21e9e23c9c2",
    ),
    "copy_service.gallina_sha256": (
        "079f6859f1121d5da6ec4d5c7d3089984cb8a442cc325f5c6e25676860da8e0b",
        holdfast_handoff_census.COPY_GALLINA_TRANSITION[0],
    ),
}
# Guarded quantifiers preserve the runtime program; the singular effect
# spelling changes the generated token inventory.
_GUARDED_QUANTIFIER_REVISIONS: Final = (
    "3969cf3d1df68c61657c6f57594b3d001b968030",
    "72816185b77746ce789660e8e30a172abdb9dcce",
)
_GUARDED_QUANTIFIER_DIGESTS: Final = {
    "source_sha256": (
        _EFFECT_SYNTAX_DIGESTS["source_sha256"][1],
        "60a0238a1f6cc6436d72e5533671166b317a226676751e599f554e16bd125fd3",
    ),
    "lowered_c_sha256": (
        _EFFECT_SYNTAX_DIGESTS["lowered_c_sha256"][1],
        "e55caccd8be0e39cbb592300179b80a57f2e40b5eea9d466cc418408cea02036",
    ),
    "gallina_sha256": (
        _EFFECT_SYNTAX_DIGESTS["gallina_sha256"][1],
        "77b98b16ba873b0c6f2388d9c69798d2fa0ab7c416e7d7db4ada5dba177e48c9",
    ),
    "statements_sha256": (
        _EFFECT_SYNTAX_DIGESTS["statements_sha256"][1],
        "db415bfb3fca27add5860228ddd9bc11d646d90ebc40f97f1ec9bc32728e44be",
    ),
    "FirstSlice.assumptions.log": (
        _EFFECT_SYNTAX_DIGESTS["FirstSlice.assumptions.log"][1],
        "15529fd8d69991137cbd386b28c3845a5442156429da7b45fb59dee651ebe4b6",
    ),
    "lexer.ml": (
        _EFFECT_SYNTAX_DIGESTS["lexer.ml"][1],
        "2fbb4e2b9453a1466caab4da2c2e586e0b533129006edae98af3c98ce1d601db",
    ),
    "parser.ml": (
        _EFFECT_SYNTAX_DIGESTS["parser.ml"][1],
        "176f6c4bd274b204f344e3c0a2965bbeae0b0fec6c1587579a9fb17a79328da6",
    ),
    "parser.mli": (
        _EFFECT_SYNTAX_DIGESTS["parser.mli"][1],
        "0888026f2cbc72205c9a3f049187cc227595a99ad655ad2078b2958b539f3daf",
    ),
}
# The rename changes the first-slice profile comment and copy example
# provenance. Keep the generated parser and the executable output fixed.
_FREEHOLD_REVISIONS: Final = (
    "ad7cbdb5df73aacf5fc3f361488e3fb152d23c7f",
    "6bd31752d5834781dab8b3a5d3996bac2c4bf29b",
)
_FREEHOLD_DIGESTS: Final = {
    "lowered_c_sha256": (
        _GUARDED_QUANTIFIER_DIGESTS["lowered_c_sha256"][1],
        "89fc0429af354b072952b0601617e7f4c5d840ec483bdcbf5e84a821bf72465c",
    ),
    "copy_service.source_sha256": (
        _EFFECT_SYNTAX_DIGESTS["copy_service.source_sha256"][1],
        "621bcbbc53e57ff7a6d0e5da31517a900fdea58709e1fbc9677f9c87b413a9ad",
    ),
    "copy_service.gallina_sha256": holdfast_handoff_census.COPY_GALLINA_TRANSITION,
}
_REVIEWED_SYNTAX_DIGESTS: Final = {
    _FREEHOLD_REVISIONS: _FREEHOLD_DIGESTS,
    _EFFECT_SYNTAX_REVISIONS: _EFFECT_SYNTAX_DIGESTS,
    _GUARDED_QUANTIFIER_REVISIONS: _GUARDED_QUANTIFIER_DIGESTS,
}
# The reviewed pure-prototype diagnostics change only strings in lexer.mll,
# parser.mly and the pure elaborator. Bind the complete generated parser set.
_DIAGNOSTIC_REVISIONS: Final = (
    "483efb37d91e34b2d7c86cb037a5cdc24e1546e1",
    "6e00873d5fe0a85ffd954e099cc71fa6cfb75660",
)
_DIAGNOSTIC_PARSER_DIGESTS: Final = {
    "lexer.ml": (
        _GUARDED_QUANTIFIER_DIGESTS["lexer.ml"][1],
        "d593fcc99b7780291350df7c88686fd6df37308407ec6eecca3a16c6ce2bb47e",
    ),
    "parser.ml": (
        _GUARDED_QUANTIFIER_DIGESTS["parser.ml"][1],
        "af3a6ce83a3474e2c98339c0097c5379517f5a905d67b92f178ac27e9e70a705",
    ),
    "parser.mli": (
        _GUARDED_QUANTIFIER_DIGESTS["parser.mli"][1],
        _GUARDED_QUANTIFIER_DIGESTS["parser.mli"][1],
    ),
}
# The new Menhir grammar factors operator precedence and the boundary between
# grouped expressions and lambda arguments. Only the implementation changes.
_PRECEDENCE_REVISIONS: Final = (
    holdfast_handoff_census.RECONSTRUCTION_REVISION,
    holdfast_handoff_census.CLIGHT_REVISION,
)
_PRECEDENCE_PARSER_DIGESTS: Final = {
    name: (current, "5a03c674368deaaafd99aef6e20f0d01f935496709e4dfc12b23f91754a147a4" if name == "parser.ml" else current)
    for name, (_, current) in _DIAGNOSTIC_PARSER_DIGESTS.items()
}
# Bitwise assignments, ownership loops, tuple punctuation and calculation
# proofs change both generated implementations and the token interface.
_LOOP_REVISIONS: Final = (
    holdfast_handoff_census.NATIVE_V2_REVISION, holdfast_handoff_census.SLOT_REVISION,
)
_LOOP_PARSER_DIGESTS: Final = {
    name: (_PRECEDENCE_PARSER_DIGESTS[name][1], current)
    for name, current in {
        "lexer.ml": "06c8295c63b0e2dfa51f2f382d868a3d7a28b3a148851a2dafe573aec814126c",
        "parser.ml": "96413759cce48facac8e01cd8adecc00dd17477d2e30978bfe844631f830d763",
        "parser.mli": "89e877f0ac750c9799107f25d415d9c2c62d803ca75508b631e9bbdeff84d92b",
    }.items()
}
# Named contract predicates and machine invariants change the generated
# parser without altering lexer or token interface.
_NAMED_REVISIONS: Final = (
    holdfast_handoff_census.DECISION_REVISION, holdfast_handoff_census.HEADER_REVISION,
)
_NAMED_PARSER_DIGESTS: Final = {
    name: (current, "547bc36c2edfbef8de377785a6490bddd7d994bb6d515c5f16578fd21bc64e6a" if name == "parser.ml" else current)
    for name, (_, current) in _LOOP_PARSER_DIGESTS.items()
}
# An optional index on collection loops changes the Menhir implementation
# while keeping both the lexer and token interface byte-identical.
_INDEXED_REVISIONS: Final = (
    holdfast_handoff_census.REJECTION_REVISION, holdfast_handoff_census.COVERAGE_REVISION,
)
_INDEXED_PARSER_DIGESTS: Final = {
    name: (current, "c999865297ec0c4fa6a0b792274149d37b1116d1f853f4262239bacff36eeff4" if name == "parser.ml" else current)
    for name, (_, current) in _NAMED_PARSER_DIGESTS.items()
}
_SCHEDULE_PARSER_DIGESTS: Final = {
    name: (current, "a33dd1f639dcd9765e02ebe198ad1ce233a1863483ada252afbd85c985137234" if name == "lexer.ml" else current)
    for name, (_, current) in _INDEXED_PARSER_DIGESTS.items()
}
_DIAGNOSTIC_ELABORATOR_PATH: Final = "tools/toolchain/__init__.py"
_DIAGNOSTIC_ELABORATOR_DIGESTS: Final = (
    "643122eaa796eba4bc0e42c9c63d423b35d3276ee7dbf503bf9922cf4151a4b7",
    "f5e80b83daa58d40ea8de3e4e597b91d290371c29e747f5cdf0017937729f2d0",
)
# The subtraction-based disjoint-extent helper changes the adapted HoldFast
# client's C and assembly, not the frozen FreeHold C baseline or its cases.
# The same revision also suppresses unused backing arguments in lowering.
_Q25BB_ADAPTER_CHANGES: Final[dict[str, tuple[str | int, str | int]]] = {
    "adapter_sha256": (
        "5e1ac763f69d1156a3ac4bfa1440c9f2589cc583a08e12bce4706f6e586fc930",
        "10d4fe854460d400dfbeb12ea266973ac78bdccb477048869a61cca165576fcd",
    ),
    "assembly_sha256": (
        "9c0d87e607013c3eedd88dc2b767093cb5679284910cbcfeea193f5b73b3dc6d",
        "ef5cb0f2809f94b35366a606ea5a1f02ccf8ffda5b59d213931810ee52845e98",
    ),
    "assembly_line_count": (19844, 20146),
    "footprint_assembly_sha256": (
        "6bd227c051e5d82face4329ec66daa638a764ca3cf946f85d696aa7a09bce87b",
        "03790de635d82b987a81861e78921bd0c3c39879abdab26104192e8ce51ff72e",
    ),
    "footprint_assembly_line_count": (8670, 8789),
    "lowered_c_sha256": (
        "afeda6f69543638c17b0c0483e19ea71d1470cf7b74dc72d2cc03bafabf018c6",
        "a53175a42119b000394dd733e7e2a50f17bca7dbbb71d0c6a4cf973edfd68b3e",
    ),
    "source_map_sha256": (
        "9edb778148bda1f658018e688b803db2c7a18fd910a308c79e8ef68cf38b8939",
        "9e42be55ef75d8b421026b923d1c05192db926dc44b97b7946062f85a07c75f7",
    ),
    "lowered_c_bytes": (171141, 171588),
}
_PACKET_SUCCESS_REVISIONS: Final = (
    holdfast_handoff_census.COVERAGE_REVISION, holdfast_handoff_census.PACKET_SUCCESS_REVISION,
)
_Q25BB_SUCCESS_PIN_ADAPTER_CHANGES: Final[dict[str, tuple[str | int, str | int]]] = {
    "adapter_sha256": (
        "10d4fe854460d400dfbeb12ea266973ac78bdccb477048869a61cca165576fcd",
        "1e73999bd908e437a10f5eb34e3312ab0b71d83d9a7289f92cab58dafa61138d",
    ),
    "assembly_sha256": (
        "ef5cb0f2809f94b35366a606ea5a1f02ccf8ffda5b59d213931810ee52845e98",
        "c89343c84283c64f28ccd1a6c471534fdf16e53613721fcea61eb99a2a0fcb1a",
    ),
    "assembly_line_count": (20146, 20151),
    "footprint_assembly_sha256": (
        "03790de635d82b987a81861e78921bd0c3c39879abdab26104192e8ce51ff72e",
        "1b72495117f32a431cee44f11944d0ad574f3681a6834b4b8c650b91cf8d4bfe",
    ),
    "footprint_assembly_line_count": (8789, 8803),
    "lowered_c_sha256": (
        "a53175a42119b000394dd733e7e2a50f17bca7dbbb71d0c6a4cf973edfd68b3e",
        "cf53a7ab4bc183edb036a2bf0cb4ff375abd1e351331f0a2563de453cfb06024",
    ),
    "source_map_sha256": (
        "51f781bb362502c2cad012df5d7966147632aa23971c44cea1670236006e1d0e",
        "a7b89ea2542ad302097c8bb4dff3752649242c4315ff392938f7984cc9bd21ac",
    ),
    "lowered_c_bytes": (171588, 172096),
}
_LIVE_ID_LAWS: Final = [
    "represented_live_id_scan_exact",
    "represented_live_id_scan_membership",
    "wrapped_live_id_scan_witness",
]
_LIVE_ID_BINDING: Final = {
    "binding_sha256": "0729a4a88e92e310d2bc622fa51b7842f7524a0b3a46885cd669851bcddb2f4b",
    "laws_sha256": "1a82e5d9762f4d52cc2b1fe348f2011ac889534636a26581d886ac62031ca48e",
    "rocq_replayed": True,
    "theorems": [
        "CopyLiveIdBinding.authored_live_id_scan_exact",
        "CopyLiveIdBinding.authored_live_id_scan_membership",
    ],
}
_FREEHOLD_LAWS_SHA256: Final = "8e25b5d00ac9a217d69afcc5ae25929316f18c42b19778471cb47bf20b8bee9d"
_Q25BB_COPY_TRIAL: Final = "tools/toolchain/cli/holdfast_copy_trial.py"
_Q25BB_RENAME_DIGESTS: Final = (
    "50e9acace599957c1e37c47b907da0b9dd53c2377db3fe595df6533bdbd075bf",
    "04636ff1d27396aa6999cc075163ff3e8aadb18639da2b15c80ea7f48c107df2",
)
_Q25BB_HASHING_PATH: Final = "tools/toolchain/hashing.py"
_Q25BB_HASHING_DIGESTS: Final = (
    "5547833144370233835ea355e3d95595398aa37df829b585453d6e093ddc1b36",
    "cd3225cbbfd7fc5f78083995548fde86dbdbe0bcc682056655bb04459dd1d832",
)
_SESSION_REVISIONS: Final = (
    holdfast_handoff_census.CLIGHT_REVISION,
    holdfast_handoff_census.SESSION_REVISION,
)
_SESSION_HELPERS: Final = {
    _DIAGNOSTIC_ELABORATOR_PATH: _DIAGNOSTIC_ELABORATOR_DIGESTS[1],
    _Q25BB_HASHING_PATH: _Q25BB_HASHING_DIGESTS[1],
}
_Q25BB_PLACEMENT_BUNDLE: Final = "holdfast-q25bb-pin-74753bf-20261130"
_Q25BB_PLACEMENT_MANIFEST_SHA: Final = "4e92dbfde6a3c1c9ccfb752a48d59839b3927b4d0d2ccdaefb488848b9e71152"

_Q35_DEPENDENCIES: Final[tuple[str, ...]] = (
    "q25am",
    "q25an",
    "q25ao",
    "q25ap",
    "q25aq",
    "q25ar",
    "q25as",
    "q25at",
    "q25ba",
)
_Q35_CLAUSES: Final[tuple[bytes, ...]] = (
    b"  - **Owner** ",
    b"  - **Start** ",
    b"  - **Check** ",
)
_Q25BA_NON_INPUT_DOCS: Final[frozenset[str]] = frozenset({
    "PLAN.md",
    "README.md",
    "AGENTS.md",
    "tools/README.md",
    "docs/README.md",
    "docs/assurance/completion-log.md",
})
_Q25BA_FROZEN_GIT_PATHS: Final[tuple[str, ...]] = (
    "examples",
    "tools/cheriasm",
    "tools/cheriasm-pin.json",
    "tools/generated/dialect-table.json",
    "tools/toolchain",
    "tools/rocq",
    "tools/parser",
    "tools/opam",
    "tools/tests",
    "tools/pyproject.toml",
    "tools/uv.lock",
    "tools/run.py",
    "COPYRIGHT.md",
    "THIRD-PARTY.md",
    "docs/language/first-release.md",
    "docs/tooling/packet-walkthrough.md",
    "docs/assurance/compiler-route-contract.md",
    "docs/assurance/workflow-contract.md",
)
_Q25BB_FROZEN_GIT_PATHS: Final[tuple[str, ...]] = (
    "examples/copy_service.hf",
    "tools/cheriasm",
    "tools/cheriasm-pin.json",
    "tools/generated/dialect-table.json",
    "examples/copy_service.cases.toml",
    "tools/rocq/copy_service_laws.v",
    "tools/tests/test_holdfast_copy_service_trial.py",
    "tools/tests/fixtures/q25bb-copy-client.c",
    "tools/tests/fixtures/q25bb-copy-client.h",
    "tools/toolchain",
    "tools/parser",
    "tools/opam",
    "tools/pyproject.toml",
    "tools/uv.lock",
    "tools/run.py",
)
_HEAVY_Q25BA_MODULES: Final[frozenset[str]] = frozenset({
    "test_holdfast_verifiedos",
    "test_holdfast_freehold",
    "test_holdfast_first_slice",
    "test_holdfast_packet",
})
_VENV_TOKEN_LOCK: Final = threading.Lock()
_HOLDFAST_VENV_TOKENS: Final[dict[Path, tuple[Path, str]]] = {}

_Q25BA_FOCUSED_MODULES: Final[tuple[str, ...]] = (
    "test_holdfast_bindings",
    "test_holdfast_elaborate",
    "test_holdfast_first_slice",
    "test_holdfast_packet",
    "test_holdfast_parser_cache",
    "test_holdfast_core_soundness",
    "test_holdfast_frontend_correspondence",
    "test_holdfast_runtime_bindings",
    "test_holdfast_trace_runtime",
)
# HoldFast --only matches substrings. The packet selector already includes
# the entry audit and source-core suites, including their Rocq replays.
_Q25BA_OPTIONAL_FOCUSED_MODULES: Final[tuple[str, ...]] = (
    "test_holdfast_smt_trial",
    "test_holdfast_fixed_width_inline_arith",
    "test_holdfast_secret_tag",
    "test_holdfast_arena_trial",
    "test_holdfast_opaque_loans",
    "test_holdfast_native_ir",
    "test_holdfast_native_stage0_ir",
    "test_holdfast_native_service",
    "test_holdfast_import_reads",
    "test_holdfast_indexed_iteration",
    "test_holdfast_bounded_pool",
)
_Q25BB_CLIENT_CLOSURE: Final[tuple[str, ...]] = (
    copy_q25bb_client.HOLDFAST_CLIENT_C,
    copy_q25bb_client.HOLDFAST_CLIENT_H,
    "tools/toolchain/__init__.py",
    "tools/toolchain/cli/__init__.py",
    _Q25BB_COPY_TRIAL,
    "tools/toolchain/hashing.py",
)

def _focused_counts(results: Iterable[tuple[str, int, str]]) -> dict[str, int]:
    """Count actual test modules once even for a selector matching several modules."""
    counts: dict[str, int] = {}
    for selector, total, log in results:
        rows = re.findall(r"^ok (test_\w+): (\d+) case\(s\)$", log, re.MULTILINE)
        _require(bool(rows) and sum(int(count) for _, count in rows) == total,
                 f"{selector}: focused module counts differ from the case summary")
        for name, count in rows:
            _require(selector in name and name not in counts, f"unexpected or duplicate focused test module: {name}")
            counts[name] = int(count)
    return counts


def _log(message: str) -> None:
    print(f"== holdfast-pin: {message}", file=sys.stderr, flush=True)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _check_effect_syntax_digests(
    baseline_revision: str,
    target_revision: str,
    previous: Mapping[str, str],
    current: Mapping[str, str],
) -> dict[str, dict[str, str]]:
    """Compare digests and record only revision-bound reviewed syntax changes."""
    _require(previous.keys() == current.keys(), "effect-syntax comparison keys differ")
    changes = {}
    for field, old in previous.items():
        new = current[field]
        expected = _REVIEWED_SYNTAX_DIGESTS.get((baseline_revision, target_revision), {}).get(field)
        if old == new and expected is None:
            continue
        _require(
            expected == (old, new),
            f"{field} drifted outside the reviewed syntax transition",
        )
        changes[field] = {"previous_sha256": old, "current_sha256": new}
    return changes


def _check_generated_parser_digests(
    baseline_revision: str,
    target_revision: str,
    previous: Mapping[str, str],
    current: Mapping[str, str],
) -> dict[str, dict[str, str]]:
    """Require exact generated parser continuity or an inspected transition."""
    _require(previous.keys() == current.keys() == {"lexer.ml", "parser.ml", "parser.mli"},
             "unexpected generated parser files")
    revisions = (baseline_revision, target_revision)
    if revisions in _REVIEWED_SYNTAX_DIGESTS:
        return _check_effect_syntax_digests(baseline_revision, target_revision, previous, current)
    expected = {
        _DIAGNOSTIC_REVISIONS: _DIAGNOSTIC_PARSER_DIGESTS,
        _PRECEDENCE_REVISIONS: _PRECEDENCE_PARSER_DIGESTS,
        _LOOP_REVISIONS: _LOOP_PARSER_DIGESTS,
        _NAMED_REVISIONS: _NAMED_PARSER_DIGESTS,
        _INDEXED_REVISIONS: _INDEXED_PARSER_DIGESTS,
        (holdfast_handoff_census.HANDOFF_REVISION, holdfast_handoff_census.SCHEDULE_REVISION): _SCHEDULE_PARSER_DIGESTS,
    }.get(revisions)
    if expected is not None:
        for name, pair in expected.items():
            _require((previous[name], current[name]) == pair,
                     f"generated parser outputs drifted: {name}")
    elif current != previous:
        # HoldFast's earlier Menhir grammar refactor changed only this output.
        old_ml, new_ml = _GENERATED_PARSER_ML_DIGESTS
        _require(dict(previous) | {"parser.ml": new_ml} == current and previous["parser.ml"] == old_ml,
                 "generated parser outputs drifted")
    return {name: {"previous_sha256": old, "current_sha256": current[name]}
            for name, old in previous.items() if old != current[name]}


def _check_q25bb_client_closure(
    baseline_revision: str,
    target_revision: str,
    previous: Mapping[str, str],
    current: Mapping[str, str],
) -> dict[str, dict[str, str]]:
    """Retain only the exact inspected client-helper changes."""
    _require(previous.keys() == current.keys() == set(_Q25BB_CLIENT_CLOSURE),
             "HoldFast Q25bb client closure changed")
    if (baseline_revision, target_revision) == _SESSION_REVISIONS:
        changes = {path: (previous_sha, holdfast_handoff_census.SESSION_SOURCES[path])
                   for path, previous_sha in _SESSION_HELPERS.items()}
    elif (baseline_revision, target_revision) == _DIAGNOSTIC_REVISIONS:
        changes = {_DIAGNOSTIC_ELABORATOR_PATH: _DIAGNOSTIC_ELABORATOR_DIGESTS}
    elif (baseline_revision, target_revision) == _FREEHOLD_REVISIONS:
        changes = {_Q25BB_COPY_TRIAL: _Q25BB_RENAME_DIGESTS}
    elif (baseline_revision, target_revision) == _PACKET_SUCCESS_REVISIONS:
        changes = {
            path: (holdfast_handoff_census.COVERAGE_SOURCES[path], holdfast_handoff_census.PACKET_SUCCESS_SOURCES[path])
            for path in ("tools/toolchain/__init__.py", _Q25BB_HASHING_PATH)
        }
    elif (baseline_revision, target_revision) == holdfast_copy.POSTCONDITION_REVISIONS:
        path = _DIAGNOSTIC_ELABORATOR_PATH
        changes = {path: (holdfast_handoff_census.HANDOFF_SOURCES[path], holdfast_handoff_census.SCHEDULE_SOURCES[path])}
    elif (baseline_revision, target_revision) == (
        holdfast_handoff_census.OWNER_REVISION, holdfast_handoff_census.INSPECTION_REVISION,
    ):
        changes = {
            path: (holdfast_handoff_census.OWNER_SOURCES[path], holdfast_handoff_census.INSPECTION_SOURCES[path])
            for path in ("tools/toolchain/__init__.py", _Q25BB_HASHING_PATH)
        }
    elif previous == current:
        return {}
    else:
        changes = {_Q25BB_HASHING_PATH: _Q25BB_HASHING_DIGESTS}
    _require(all(previous[path] == before for path, (before, _) in changes.items())
             and dict(previous) | {path: after for path, (_, after) in changes.items()} == current,
             "HoldFast Q25bb client closure changed")
    return {path: {"previous_sha256": before, "current_sha256": after}
            for path, (before, after) in changes.items()}


def _check_q25bb_adapter_outputs(
    baseline_revision: str,
    target_revision: str,
    previous: Mapping[str, Any],
    current: Mapping[str, Any],
) -> dict[str, dict[str, str | int]]:
    """Keep adapted output identity strict and distinguish its reviewed change."""
    old_client, client = previous["frozen_c_client"], current["frozen_c_client"]
    old_cc, cc = old_client["compcert"], client["compcert"]
    changes = {
        _DIAGNOSTIC_REVISIONS: _Q25BB_ADAPTER_CHANGES,
        _PACKET_SUCCESS_REVISIONS: _Q25BB_SUCCESS_PIN_ADAPTER_CHANGES,
    }.get((baseline_revision, target_revision))
    if changes is None:
        _require(old_cc["assembly_sha256"] == cc["assembly_sha256"]
                 and old_client["adapter_sha256"] == client["adapter_sha256"],
                 "Q25bb local qualification invariants failed: adapter output drift")
        return {}
    assembly_fields = tuple(name for name in changes if "assembly_" in name)
    lowering_fields = ("lowered_c_sha256", "source_map_sha256")
    adapter_fields = ("adapter_sha256", *assembly_fields)

    def fields(qualification: Mapping[str, Any]) -> dict[str, str | int]:
        client = qualification["frozen_c_client"]
        compiler = client["compcert"]
        replay = qualification["revised_adapter_target_replay"]
        lowered = qualification["source_example"]["lowered_receipt"]
        values = {"adapter_sha256": client["adapter_sha256"],
                  **{name: compiler[name] for name in assembly_fields}}
        _require(all(replay[name] == values[name] for name in adapter_fields),
                 "Q25bb revised adapter replay does not bind the client outputs")
        return cast("dict[str, str | int]", {
            **values, **{name: lowered[name] for name in lowering_fields},
            "lowered_c_bytes": qualification["measurements"]["lowered_c_bytes"],
        })

    old_values, values = fields(previous), fields(current)
    for name, expected in changes.items():
        _require((old_values[name], values[name]) == expected,
                 f"Q25bb reviewed adapter output drifted: {name}")
    _require(_without(old_client, "adapter_sha256", "compcert") == _without(client, "adapter_sha256", "compcert")
             and _without(old_cc, "ccomp", *assembly_fields) == _without(cc, "ccomp", *assembly_fields),
             "Q25bb reviewed adapter changed frozen client or compiler observations")
    _require(_without(previous["revised_adapter_target_replay"], *adapter_fields)
             == _without(current["revised_adapter_target_replay"], *adapter_fields)
             and previous["fault_controls"] == current["fault_controls"],
             "Q25bb reviewed adapter changed replay or footprint controls")
    _require(_without(previous["source_example"], "lowered_receipt")
             == _without(current["source_example"], "lowered_receipt"),
             "Q25bb reviewed adapter changed source or proof observations")
    return {name: {"previous": old_values[name], "current": values[name]} for name in values}


def _check_copy_live_id_laws(
    baseline_revision: str,
    target_revision: str,
    prior: Mapping[str, Any],
    current: Mapping[str, Any],
    laws_sha256: str,
) -> None:
    """Require continuity of the proof inventory and the reviewed live-ID extension."""
    old_laws = prior["rocq_laws_theorems"]
    old_binding = prior["source_example"].get("live_id_binding")
    new_binding = current["source_example"].get("live_id_binding")
    expected_laws = old_laws
    _require(len(old_laws) == (15 if old_binding is not None else 12), "unexpected prior copy-service laws")
    if (baseline_revision, target_revision) == _GUARDED_QUANTIFIER_REVISIONS:
        _require(len(old_laws) == 12 and old_binding is None, "unexpected prior copy-service laws")
        expected_laws = old_laws[:2] + _LIVE_ID_LAWS + old_laws[2:]
        _require(new_binding == _LIVE_ID_BINDING, "copy live-ID binding drifted")
        old_fp = prior["revised_adapter_target_replay"]["footprint_controls"]
        new_fp = current["revised_adapter_target_replay"]["footprint_controls"]
        positive = old_fp["positive"] | {
            "checks": old_fp["positive"]["checks"] + [
                "wrapped_duplicate_refused_without_caller_reads_or_ring_changes",
                "retired_id_reused_with_stale_metadata_outside_live_interval",
            ],
            "footprint_c_sha256": "bf1f627e0c8109a44c9f1a431c348208a2166d00e2b954e2de6784e4f69aad90",
        }
        negatives = old_fp["negative_controls"] | {
            name: {"caught": True, "expected_exit": code, "observed_o0": code, "observed_o2": code}
            for name, code in (("scan_only_oldest_live_id", 27), ("scan_all_physical_slots", 28))
        }
        _require(
            new_fp == old_fp | {"positive": positive, "negative_controls": negatives},
            "copy live-ID footprint controls drifted",
        )
    elif (baseline_revision, target_revision) == _FREEHOLD_REVISIONS:
        _require(old_binding == _LIVE_ID_BINDING
                 and new_binding == _LIVE_ID_BINDING | {"laws_sha256": _FREEHOLD_LAWS_SHA256},
                 "copy live-ID binding drifted during the FreeHold rename")
    elif (baseline_revision, target_revision) == holdfast_copy.POSTCONDITION_REVISIONS:
        path = "tools/rocq/copy_service_laws.v"
        _require(old_binding == _LIVE_ID_BINDING | {"laws_sha256": holdfast_handoff_census.HANDOFF_SOURCES[path]}
                 and new_binding == _LIVE_ID_BINDING | {"laws_sha256": holdfast_handoff_census.SCHEDULE_SOURCES[path]},
                 "copy live-ID binding drifted with the new postconditions")
    else:
        _require(new_binding == old_binding, "copy live-ID binding drifted outside the reviewed transition")
    _require(current["rocq_laws_theorems"] == expected_laws, "copy-service law inventory drifted")
    if new_binding is not None:
        _require(
            new_binding["laws_sha256"] == laws_sha256
            and current["source_example"]["rocq_replayed"] is True
            and current["source_example"]["rocq_axioms"] == [],
            "copy live-ID binding is not backed by the checked laws and source",
        )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _packet_checksum_program(
    core: Mapping[str, Any], rocq: Mapping[str, Any],
) -> dict[str, int] | None:
    core_claims = {
        "authored_checksum_matches_reference",
        "authored_checksum_reads_payload_prefix",
        "authored_checksum_reads_present_bytes",
        "authored_checksum_case_controls",
    }
    binding_claims = {"binding_checksum_matches_reference", "binding_checksum_reads_present_bytes"}
    checked_core = set(rocq["core_theorems"])
    checked_binding = set(rocq["binding_theorems"])
    if "checksum_program" not in core and not (core_claims & checked_core or binding_claims & checked_binding):
        return None

    program = core.get("checksum_program")
    _require(
        isinstance(program, dict) and set(program) == {"seed", "start", "limit", "payload_offset"}
        and all(type(value) is int and value >= 0 for value in program.values()),
        "packet checksum program is missing or malformed",
    )
    _require(
        core_claims <= checked_core and binding_claims <= checked_binding,
        "packet checksum program is missing checked core or binding claims",
    )
    return cast(dict[str, int], program)


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def _json_digest(value: object) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    ).encode("ascii")
    return _sha256(encoded)


def _write_json(path: Path, payload: object) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    return raw


def _without(mapping: Mapping[str, Any], *keys: str) -> dict[str, Any]:
    return {key: value for key, value in mapping.items() if key not in keys}


_PYTHON_REVISIONS: Final = (
    holdfast_handoff_census.REPRESENTATION_REVISION, holdfast_handoff_census.NATIVE_V2_REVISION,
)
_PYTHON_DIGESTS: Final = (
    "590b740e77fd712c89d8910e702d0071709c72fb713084bda84b038e1040769a",
    "abc86eafb1d5a3a91cd048a26a699dc390df47e5a1ffb611680526673ca58ead",
)


def _compare_execution_inputs(
    baseline: str, target: str, previous: Mapping[str, str], current: Mapping[str, str],
) -> dict[str, str]:
    """Bind the guest interpreter update to the reviewed pair of HoldFast revisions."""
    before = _without(previous, "ccomp")
    after = _without(current, "ccomp")
    if (baseline, target) != _PYTHON_REVISIONS:
        _require(before == after, "execution_inputs drifted")
        return {}
    old, new = _PYTHON_DIGESTS
    _require(before.get("python") == old and after == before | {"python": new},
             "execution_inputs drifted outside the reviewed Python transition")
    return {"previous_sha256": old, "current_sha256": new}


def _compare_compiler(previous: str, current: str) -> dict[str, str]:
    if previous == current:
        return {}
    _require(
        (previous, current) == (copy_q25bb_client.COMPILER_SHA256, copy_q25bb_client.Q39_COMPILER_SHA256),
        "compiler digest differs from the reviewed Q39 transition",
    )
    return {"previous_sha256": previous, "current_sha256": current}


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
        timeout=60,
    )


def _load_bound_json(path: Path, expected_sha256: str) -> dict[str, Any]:
    raw = path.read_bytes()
    _require(_sha256(raw) == expected_sha256, f"retained file digest changed: {path}")
    parsed = json.loads(raw.decode("utf-8"))
    _require(isinstance(parsed, dict), f"expected JSON object in {path}")
    return cast(dict[str, Any], parsed)


def _bundle_member_bytes(bundle_dir: Path, manifest: Mapping[str, Any], name: str) -> bytes:
    files = cast(Mapping[str, Any], manifest["files"])
    _require(name in files, f"missing bundle member {name} in {bundle_dir}")
    entry = cast(Mapping[str, Any], files[name])
    stored = retained_evidence.read_record(bundle_dir / str(entry.get("path", name)))
    encoding = entry.get("encoding", "identity")
    if encoding == "gzip":
        _require(
            len(stored) == entry["stored_bytes"] and _sha256(stored) == entry["stored_sha256"],
            f"retained gzip member differs: {bundle_dir / name}",
        )
        decoded = gzip.decompress(stored)
    else:
        _require(encoding == "identity", f"unexpected encoding {encoding!r} for {name}")
        decoded = stored
    _require(
        len(decoded) == entry["bytes"] and _sha256(decoded) == entry["sha256"],
        f"retained decoded member differs: {bundle_dir / name}",
    )
    return decoded


def _bundle_member_json(bundle_dir: Path, manifest: Mapping[str, Any], name: str) -> dict[str, Any]:
    parsed = json.loads(_bundle_member_bytes(bundle_dir, manifest, name).decode("utf-8"))
    _require(isinstance(parsed, dict), f"expected JSON object in {bundle_dir / name}")
    return cast(dict[str, Any], parsed)


def _run_control(call: Callable[[], object], expected_message: str) -> dict[str, str]:
    try:
        call()
    except ValueError as error:
        if expected_message in str(error):
            return {"verdict": "refused", "diagnostic": str(error)}
        raise
    raise ValueError(f"negative control passed unexpectedly: {expected_message}")


def _local_dependencies(env: dict[str, str], root: Path) -> None:
    """Give the detached guest clone the dependency locations visible to FreeHold."""
    for name in ("GitFanout", "CheriAsm"):
        sibling = holdfast_pin.sibling_repo(root, name)
        key = f"{name.upper()}_REPO"
        if env.get(key, "") == "" and (sibling / ".git").exists():
            env[key] = str(sibling)


def _holdfast_env(
    lane: Path,
    *,
    build_root: Path | None = None,
    simulator_build_dir: Path | None = None,
    model_dir: Path | None = None,
    include_vos_vars: bool = True,
) -> dict[str, str]:
    env = dict(os.environ)
    env["UV_OFFLINE"] = "1"
    env["HOLDFAST_TARGET"] = str(Path(__file__).resolve().parents[1] / "holdfast-target.json")
    env["PYTHONPYCACHEPREFIX"] = str(lane / "pycache")
    if include_vos_vars:
        _local_dependencies(env, Path(__file__).resolve().parents[2])
        if build_root is not None:
            env["VOS_BUILD_ROOT"] = str(build_root)
        if simulator_build_dir is not None:
            env["VOS_BUILD_DIR"] = str(simulator_build_dir)
        if model_dir is not None:
            env["VOS_MODEL"] = str(model_dir)
    else:
        for key in ("VOS_BUILD_ROOT", "VOS_BUILD_DIR", "VOS_MODEL"):
            env.pop(key, None)
    return env


def q25ba_reuse_eligible(changed_files: Iterable[str]) -> bool:
    """Return True iff every changed HoldFast path is outside Q25ba inputs."""
    return all(path in _Q25BA_NON_INPUT_DOCS for path in changed_files)


def q25bb_reuse_eligible(changed_files: Iterable[str]) -> bool:
    """Return True iff every changed HoldFast path is outside Q25bb inputs."""
    for path in changed_files:
        if path in _Q25BA_NON_INPUT_DOCS:
            continue
        if path == "examples/first_slice.hf":
            continue
        if path.startswith("docs/") and path != "docs/assurance/workflow-contract.md":
            continue
        if path.startswith("tools/rocq/") and "copy_service" not in path:
            continue
        if (
            path.startswith("tools/tests/")
            and path != "tools/tests/test_holdfast_copy_service_trial.py"
            and not path.startswith("tools/tests/fixtures/q25bb-copy-client")
        ):
            continue
        return False
    return True


def _run_holdfast_cli(
    source: Path,
    argv: list[str],
    *,
    env: Mapping[str, str],
    timeout: int = 600,
) -> subprocess.CompletedProcess[str]:
    resolved = source.resolve()
    with _VENV_TOKEN_LOCK:
        cached = _HOLDFAST_VENV_TOKENS.get(resolved)
    if cached is not None and cached[0].is_file():
        venv_python, token = cached
        cli_env = dict(env)
        cli_env["_VOS_TOOL_ENV"] = token
        cli_env.setdefault("PYTHONUTF8", "1")
        cmd = [str(venv_python), "-B", "tools/run.py", *argv]
    else:
        cli_env = dict(env)
        cmd = ["python3", "tools/run.py", *argv]
    return subprocess.run(
        cmd,
        cwd=source,
        env=cli_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _parser_python(source: Path) -> Path:
    """Use the parser's locked inspection environment even when tests also installed the development group."""
    return source / "out/venv-linux-inspection/bin/python"


def _run_holdfast_probe(
    source: Path,
    script: str,
    args: list[str],
    *,
    env: Mapping[str, str],
    extra_pythonpath: list[Path] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    python_bin = _parser_python(source)
    _require(python_bin.is_file(), f"HoldFast venv Python missing at {python_bin}")
    probe_env = dict(env)
    paths = [str(source / "tools")]
    if extra_pythonpath is not None:
        paths.extend(str(item) for item in extra_pythonpath)
    probe_env["PYTHONPATH"] = ":".join(paths)
    completed = subprocess.run(
        [str(python_bin), "-B", "-c", script, *args],
        cwd=source,
        env=probe_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise ValueError(
            f"HoldFast probe failed ({completed.returncode}): {completed.stdout}\n{completed.stderr}"
        )
    parsed = json.loads(completed.stdout)
    _require(isinstance(parsed, dict), "HoldFast probe must print JSON object")
    return cast(dict[str, Any], parsed)


def _warm_holdfast_toolchain(source: Path, lane: Path, build_root: Path) -> None:
    warm_env = _holdfast_env(lane, build_root=build_root, include_vos_vars=True)
    help_proc = _run_holdfast_cli(source, ["holdfast-parser", "--help"], env=warm_env, timeout=300)
    _require(
        help_proc.returncode == 0,
        f"HoldFast venv warmup failed:\n{help_proc.stdout}\n{help_proc.stderr}",
    )
    probe = _run_holdfast_probe(
        source,
        "import json\nfrom pathlib import Path\nfrom toolchain import parser, toolenv\n"
        "with parser.cached_build(Path('.')) as pbin:\n"
        "    token = toolenv.environment_token(Path('.'), 'linux', environment='inspection')\n"
        "    print(json.dumps({'parser': str(pbin), 'token': token}))\n",
        [],
        env=warm_env,
    )
    token = probe.get("token")
    venv_python = _parser_python(source)
    if isinstance(token, str) and token and venv_python.is_file():
        with _VENV_TOKEN_LOCK:
            _HOLDFAST_VENV_TOKENS[source.resolve()] = (venv_python, token)


def prepare_holdfast_clone(
    holdfast_repo: Path,
    revision: str,
    lane: Path,
    menhir_cache: Path,
    menhir_fork_rev: str,
    *,
    warm_toolchain: bool = True,
) -> tuple[Path, Path]:
    """Create or verify an isolated detached HoldFast clone at `revision` and stage Menhir cache."""
    lane.mkdir(parents=True, exist_ok=True)
    source = lane / "source"
    build_root = lane / "build"
    menhir_dir = build_root / "holdfast-menhir-fork"
    menhir_dir.mkdir(parents=True, exist_ok=True)

    archive_name = f"Menhir-{menhir_fork_rev}.tar"
    cached_tar = menhir_cache / archive_name
    staged_tar = menhir_dir / archive_name
    if cached_tar.is_file() and not staged_tar.exists():
        shutil.copyfile(cached_tar, staged_tar)

    if not (source / ".git").exists():
        subprocess.run(
            [
                "git",
                "-c",
                f"safe.directory={holdfast_repo.resolve()}",
                "clone",
                "--no-local",
                "--no-checkout",
                str(holdfast_repo.resolve()),
                str(source),
            ],
            check=True,
            timeout=120,
        )
    subprocess.run(
        [
            "git",
            "-c",
            f"safe.directory={source.resolve()}",
            "-C",
            str(source),
            "fetch",
            "--no-tags",
            str(holdfast_repo.resolve()),
            revision,
        ],
        capture_output=True,
        check=False,
        timeout=60,
    )
    _git(source, "checkout", "--detach", revision)
    head = _git(source, "rev-parse", "HEAD").decode("utf-8").strip()
    _require(head == revision, f"HoldFast clone HEAD {head} != {revision}")
    status = _git(source, "status", "--porcelain").decode("utf-8").strip()
    _require(not status, f"HoldFast clone is dirty:\n{status}")
    if warm_toolchain:
        _warm_holdfast_toolchain(source, lane, build_root)
    return source, build_root


def _plan_section(plan: bytes, item: str) -> bytes:
    marker = f'<a id="{item}"></a>\n\n'.encode()
    _require(plan.count(marker) == 1, f"ambiguous HoldFast section: {item}")
    return plan.split(marker)[1].split(b"\n\n", 1)[0]


def _item_title_stem(line: bytes) -> bytes:
    return line.split(b" \xc2\xb7 ", 1)[0]


def _read_q35_contracts(
    before_plan: bytes,
    after_plan: bytes,
    previous_report: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    prior_contracts = cast(Mapping[str, Mapping[str, Any]], previous_report["holdfast"]["producer_contracts"])
    for item in _Q35_DEPENDENCIES:
        before = _plan_section(before_plan, item)
        after = _plan_section(after_plan, item)
        before_lines = before.splitlines()
        after_lines = after.splitlines()
        before_clauses = tuple(line for line in before_lines if line.startswith(_Q35_CLAUSES))
        after_clauses = tuple(line for line in after_lines if line.startswith(_Q35_CLAUSES))
        _require(
            _item_title_stem(before_lines[0]) == _item_title_stem(after_lines[0])
            and len(before_clauses) == len(_Q35_CLAUSES)
            and before_clauses == after_clauses,
            f"HoldFast producer contract changed: {item}",
        )
        result = {
            "before_sha256": _sha256(before),
            "after_sha256": _sha256(after),
            "producer_clauses_sha256": _sha256(b"\n".join(after_clauses)),
            "non_contract_changed": before != after,
        }
        prior = prior_contracts[item]
        _require(
            result["before_sha256"] == prior["after_sha256"]
            and result["producer_clauses_sha256"] == prior["producer_clauses_sha256"],
            f"HoldFast producer contract continuity changed: {item}",
        )
        results[item] = result
    return results


def _verify_q35_recorded_inputs(
    root: Path,
    caller_dir: Path,
    caller_manifest: Mapping[str, Any],
    caller_report: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    closure = importlib.import_module("sail-tag-outcomes.canonical_closure")
    recorded = _bundle_member_json(caller_dir, caller_manifest, "inputs.json.gz")
    recipe = json.loads((root / "tools/sail-tag-outcomes/candidate.json").read_text(encoding="utf-8"))
    baseline = recipe["frozen_canonical_conservativity_manifest"]
    bound_files = {
        "driver_sha256": "tools/sail-tag-outcomes/canonical_closure.py",
        "candidate_recipe_sha256": "tools/sail-tag-outcomes/candidate.json",
        "support_recipe_sha256": "tools/opam/sail-support-qualification.json",
        "canonical_diagnostic_manifest_sha256": closure.CANONICAL_DIAGNOSTIC_MANIFEST_REL,
        "canonical_callers_manifest_sha256": closure.CANONICAL_CALLERS_MANIFEST_REL,
        "frozen_canonical_conservativity_manifest_sha256": baseline["path"],
        "tag_interpreter_source_sha256": "tools/sail-tag-outcomes/TagInterpreter.v",
        "tag_conservativity_source_sha256": "tools/sail-tag-outcomes/TagConservativity.v",
        "canonical_bridge_source_sha256": closure.CANONICAL_BRIDGE_REL,
        "canonical_tag_conservativity_source_sha256":
            "tools/sail-tag-outcomes/CanonicalTagConservativity.v",
    }
    checked = {path: str(recorded[key]) for key, path in bound_files.items()}
    checked.update(cast(Mapping[str, str], caller_report["private_replay"]["verifiedos_producer_lock_sha256"]))
    support = holdfast_q35.verify_caller_inputs(root, checked)
    holdfast_q35.verify_reader_sources(root, recorded["reading_sources_sha256"])
    assumptions = _bundle_member_json(caller_dir, caller_manifest, "assumptions.json.gz")
    kernel = _bundle_member_json(caller_dir, caller_manifest, "kernel-check.json")
    installed = _bundle_member_json(caller_dir, caller_manifest, "installed-comparison.json")
    closure.verify_frozen_canonical_closure(
        root / baseline["path"], baseline["sha256"], assumptions, kernel, installed,
    )
    return {
        "bound_input_inventory": caller_manifest["files"]["inputs.json.gz"]["sha256"],
        "checkout_sha256": checked,
        "reader_sources_sha256": recorded["reading_sources_sha256"],
        "historical_closed_declarations": assumptions["total_declarations"],
        "historical_recursive_kernel_targets": kernel["target_modules"],
        "historical_recursive_kernel_axioms": kernel["expected_axioms"],
    }, support


def _verify_q35_private_replay(
    root: Path,
    caller_dir: Path,
    caller_manifest: Mapping[str, Any],
    support_cfg: Mapping[str, Any],
) -> dict[str, Any]:
    closure = importlib.import_module("sail-tag-outcomes.canonical_closure")
    common = importlib.import_module("sail-tag-outcomes._common")
    recorded = _bundle_member_json(caller_dir, caller_manifest, "inputs.json.gz")
    recipe_path = root / "tools/sail-tag-outcomes/candidate.json"
    recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
    diag = root / closure.CANONICAL_DIAGNOSTIC_MANIFEST_REL
    baseline = recipe["frozen_canonical_conservativity_manifest"]
    bound_files = {
        "driver_sha256": root / "tools/sail-tag-outcomes/canonical_closure.py",
        "candidate_recipe_sha256": recipe_path,
        "canonical_diagnostic_manifest_sha256": diag,
        "canonical_callers_manifest_sha256": root / closure.CANONICAL_CALLERS_MANIFEST_REL,
        "frozen_canonical_conservativity_manifest_sha256": root / baseline["path"],
        "tag_interpreter_source_sha256": root / "tools/sail-tag-outcomes/TagInterpreter.v",
        "tag_conservativity_source_sha256": root / "tools/sail-tag-outcomes/TagConservativity.v",
        "canonical_bridge_source_sha256": root / closure.CANONICAL_BRIDGE_REL,
        "canonical_tag_conservativity_source_sha256":
            root / "tools/sail-tag-outcomes/CanonicalTagConservativity.v",
        "rocq_sha256": Path(closure.DEFAULT_ROCQ_PREFIX) / "bin/rocq",
        "rocqchk_sha256": Path(closure.DEFAULT_ROCQ_PREFIX) / "bin/rocqchk",
    }
    for key, path in bound_files.items():
        closure.require_sha(path, recorded[key])
    whole_term = closure.verify_whole_term_inputs(
        Path(closure.DEFAULT_WHOLE_TERM_DIR), diag.parent / "compile-result.json",
    )
    support = closure.verify_canonical_support_inputs(
        Path(closure.DEFAULT_CANONICAL_SUPPORT), diag.parent / "closure-reading.json",
        support_cfg["support_modules"],
    )
    _require(whole_term == recorded["whole_term_files"], "private whole term changed")
    _require(support == recorded["canonical_support_modules"], "private support changed")
    stdpp = common.tree_sha(Path(closure.DEFAULT_STDPP))
    _require(stdpp == recorded["stdpp_sha256"], "private stdpp closure changed")
    assumptions = _bundle_member_json(caller_dir, caller_manifest, "assumptions.json.gz")
    kernel = _bundle_member_json(caller_dir, caller_manifest, "kernel-check.json")
    installed = _bundle_member_json(caller_dir, caller_manifest, "installed-comparison.json")
    closure.verify_frozen_canonical_closure(
        root / baseline["path"], baseline["sha256"], assumptions, kernel, installed,
    )
    return {
        "status": "reused",
        "bound_input_inventory": caller_manifest["files"]["inputs.json.gz"]["sha256"],
        "whole_term_module_count": len(whole_term),
        "support_module_count": len(support),
        "stdpp_file_count": len(stdpp),
        "reader_source_count": len(recorded["reading_sources_sha256"]),
        "closed_declaration_count": assumptions["total_declarations"],
        "kernel_targets": kernel["target_modules"],
        "recursive_kernel_axioms": kernel["expected_axioms"],
    }


def _verify_q35_emitter(
    root: Path, previous_report: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    evidence = root / holdfast_pin.EVIDENCE_REL
    preflight = emitter.preflight_checkout(root)
    _require(
        _without(preflight, "checkout", "frozen_comparison", "model_inputs")
        == _without(previous_report["emitter_preflight"], "checkout", "frozen_comparison", "model_inputs"),
        "frozen emitter toolchain changed",
    )
    raw_dir = evidence / _Q35_EMULATOR_BUNDLE
    raw_manifest = _load_bound_json(raw_dir / "manifest.json", _Q35_EMULATOR_MANIFEST_SHA)
    prior = _bundle_member_json(raw_dir, raw_manifest, "emulator-identity.json")
    pair_dir = evidence / _Q35_PAIR_BUNDLE
    pair_manifest = _load_bound_json(pair_dir / "manifest.json", prior["retained_manifest_sha256"])
    model_inputs = cast(Mapping[str, Any], preflight["model_inputs"])
    previous_pair_inputs = previous_report.get(
        "emulator_pair_model_inputs", previous_report["emitter_preflight"]["model_inputs"],
    )
    pair_inputs = {current: prior[previous] for current, previous in (
        ("sources_aggregate", "retained_source_aggregate"),
        ("configuration_sha256", "retained_configuration_sha256"),
        ("project_file_sha256", "retained_project_sha256"),
    )}
    _require(all(previous_pair_inputs[key] == value for key, value in pair_inputs.items()),
             "historical model inputs differ from the paired emulator receipt")
    _require(model_inputs["configuration_sha256"] == pair_inputs["configuration_sha256"],
             "current model configuration differs from the paired emulator receipt")
    for label, entry in prior["populations"].items():
        name = entry["flags_source"]
        _require(
            pair_manifest["files"][name]["sha256"] == entry["retained_receipt_sha256"],
            f"retained emulator identity differs: {name}",
        )
        receipt = _bundle_member_json(pair_dir, pair_manifest, name)
        selected = receipt["toolchain"]
        old_override = os.environ.get("SAIL_PLUGIN_DIR")
        try:
            os.environ["SAIL_PLUGIN_DIR"] = ":".join(selected["plugin_directories"])
            live = rocqterm.toolchain(selected["sail"]["path"], selected["z3"]["path"])
        finally:
            if old_override is None:
                os.environ.pop("SAIL_PLUGIN_DIR", None)
            else:
                os.environ["SAIL_PLUGIN_DIR"] = old_override
        _require(live == selected, f"live {label} Sail toolchain differs from the retained pair")
    _require(prior["populations"] == previous_report["emulator_pair"], "live emulator pair changed")
    return preflight, prior["populations"], pair_inputs


def rebind_q35(
    root: Path,
    source: Path,
    pin_doc: Mapping[str, Any],
    target_revision: str,
    lane: Path,
) -> tuple[dict[str, Any], list[retained_evidence.Member]]:
    """Run the Q35 native handoff verification against `source` at `target_revision`."""
    evidence = root / holdfast_pin.EVIDENCE_REL
    q35_entry = cast(Mapping[str, str], pin_doc["replays"]["q35"])
    prev_manifest_path = evidence / q35_entry["path"]
    prev_manifest = _load_bound_json(prev_manifest_path, q35_entry["sha256"])
    previous = _bundle_member_json(prev_manifest_path.parent, prev_manifest, "report.json")
    previous_rev = str(pin_doc["revision"])
    _require(
        previous["holdfast"]["revision"] == previous_rev
        and previous["scope"] == "checkout and native inputs",
        "preceding Q35 report lacks expected pin and native inputs",
    )

    def read_holdfast(requested_pin: str) -> tuple[dict[str, Any], dict[str, str]]:
        _require(requested_pin == target_revision, f"expected current HoldFast pin {target_revision}")
        _require(
            _git(source, "rev-parse", "HEAD").decode("utf-8").strip() == target_revision,
            "HoldFast checkout differs from target pin",
        )
        _require(
            _git(source, "merge-base", previous_rev, target_revision).decode("utf-8").strip() == previous_rev,
            "HoldFast pin does not descend from predecessor",
        )
        before_plan = _git(source, "show", f"{previous_rev}:PLAN.md")
        after_plan = _git(source, "show", f"{target_revision}:PLAN.md")
        contracts = _read_q35_contracts(before_plan, after_plan, previous)
        marker = b"  - **Start** Use the canonical Sail term"
        _require(after_plan.count(marker) == 1, "Q25am control marker is ambiguous")
        substituted = after_plan.replace(marker, b"  - **Start** Use a substituted Sail term", 1)
        clause_control = _run_control(
            lambda: _read_q35_contracts(before_plan, substituted, previous),
            "HoldFast producer contract changed: q25am",
        )
        changed_paths = set(_git_changed_files(source, previous_rev, target_revision))
        previous_paths = holdfast_pin.q35_source_producers(previous_rev)
        producer_paths = previous_paths | holdfast_pin.q35_source_producers(target_revision)
        paths = sorted(changed_paths | producer_paths)
        before = _git_oids(source, previous_rev, paths)
        after = _git_oids(source, target_revision, paths)
        files = {path: {"before": before[path], "after": after[path]} for path in paths}
        for path in sorted(previous_paths):
            _require(
                before[path] == previous["holdfast"]["consumer_files"][path]["after"],
                f"preceding consumer source object differs: {path}",
            )
        return {
            "previous_revision": previous_rev,
            "revision": target_revision,
            "producer_contracts": contracts,
            "consumer_files": files,
            "changed_producer_files": sorted(changed_paths & producer_paths),
        }, clause_control

    holdfast_section, clause_control = read_holdfast(target_revision)
    caller_dir = evidence / _Q35_CALLER_BUNDLE
    caller_manifest = _load_bound_json(caller_dir / "manifest.json", _Q35_CALLER_MANIFEST_SHA)
    caller_report = _bundle_member_json(caller_dir, caller_manifest, "report.json")
    retained, support = _verify_q35_recorded_inputs(root, caller_dir, caller_manifest, caller_report)
    _require(retained == previous["retained_caller_replay"], "retained caller reading changed")
    private = _verify_q35_private_replay(root, caller_dir, caller_manifest, support)
    _require(private == previous["private_replay"], "private caller inputs changed")
    preflight, emulator_pair, pair_inputs = _verify_q35_emitter(root, previous)
    readers = holdfast_q35.verify_reader_sources(root, retained["reader_sources_sha256"])

    out_dir = lane / "q35"
    out_dir.mkdir(parents=True, exist_ok=True)
    vos_env = _holdfast_env(lane, include_vos_vars=False)
    q35_tests = (
        ("test_sail_emitter_qualification", "emitter-tests.log"),
        ("test_sail_tag_outcomes", "tag-outcomes-tests.log"),
    )

    def _run_q35_test(item: tuple[str, str]) -> tuple[str, str, int, Path, bytes]:
        test_mod, log_name = item
        mod_env = dict(vos_env)
        mod_env["PYTHONPYCACHEPREFIX"] = str(out_dir / "pycache" / test_mod)
        proc = subprocess.run(
            [sys.executable, "-B", "tools/run.py", "test", "--only", test_mod],
            cwd=root,
            env=mod_env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        combined = proc.stdout + proc.stderr
        _require(proc.returncode == 0, f"FreeHold {test_mod} failed:\n{combined}")
        matches = [
            match
            for line in combined.splitlines()
            if (match := re.fullmatch(rf"ok {test_mod}: ([1-9]\d*) case\(s\)", line))
        ]
        _require(len(matches) == 1, f"missing focused test verdict for {test_mod}")
        log_path = out_dir / log_name
        log_bytes = combined.encode("utf-8")
        log_path.write_bytes(log_bytes)
        return test_mod, log_name, int(matches[0][1]), log_path, log_bytes

    with ThreadPoolExecutor(max_workers=len(q35_tests)) as pool:
        test_results = list(pool.map(_run_q35_test, q35_tests))
    verdicts: dict[str, dict[str, Any]] = {
        test_mod: {"cases": case_count, "sha256": _sha256(log_bytes)}
        for test_mod, _, case_count, _, log_bytes in test_results
    }
    logs: list[tuple[str, Path]] = [(log_name, log_path) for _, log_name, _, log_path, _ in test_results]

    report = {
        "schema": "verifiedos-holdfast-q35-rebind/14",
        "scope": "checkout and native inputs",
        "driver_path": "tools/vos/holdfast_pin_replay.py",
        "driver_sha256": _sha256_file(root / "tools/vos/holdfast_pin_replay.py"),
        "verifiedos_revision": _git(root, "rev-parse", "HEAD").decode("utf-8").strip(),
        "previous_handoff_manifest_sha256": q35_entry["sha256"],
        "caller_replay_manifest_sha256": _Q35_CALLER_MANIFEST_SHA,
        "holdfast": holdfast_section,
        "emitter_preflight": preflight,
        "emulator_pair": emulator_pair,
        "emulator_pair_model_inputs": pair_inputs,
        "current_reader_sources_sha256": readers,
        "retained_caller_replay": retained,
        "private_replay": private,
        "focused_tests": verdicts,
        "controls": {
            "stale_pin": _run_control(
                lambda: read_holdfast(previous_rev),
                f"expected current HoldFast pin {target_revision}",
            ),
            "changed_producer_clause": clause_control,
        },
        "q25am_start": previous["q25am_start"],
        "q25ao_start": previous["q25ao_start"],
        "q35p_next_input": previous["q35p_next_input"],
    }
    report_path = out_dir / "report.json"
    _write_json(report_path, report)
    members = [
        retained_evidence.Member(report_path, "report.json"),
        *[retained_evidence.Member(path, name) for name, path in logs],
    ]
    return report, members


def _relative_elf_hashes(receipt: Mapping[str, Any]) -> dict[str, str]:
    directory = Path(str(receipt["directory"]))
    hashes = cast(Mapping[str, str], receipt["artifacts_sha256"])
    return {
        str(Path(name).relative_to(directory)): value
        for name, value in hashes.items()
        if name.endswith(".elf")
    }


def _check_q25ba_refusals(
    source: Path,
    handoff: Mapping[str, Any],
    previous_rev: str,
    lane: Path,
    env: Mapping[str, str],
) -> dict[str, Any]:
    project = holdfast_handoff_census.handoff_project(handoff["git_revision"])
    compiler = handoff[f"{project}_tools"]["ccomp"]
    variants: dict[str, tuple[tuple[str, ...], object, str]] = {
        "core-replay-omitted": (
            ("local_producers", "Q25as", "live_check", "rocq_verified"),
            False,
            "Q25as has inconsistent Rocq replay status",
        ),
        "wrong-core-outcome": (
            ("local_producers", "Q25as", "live_check", "packet_outcomes", "bad_magic_or_flags"),
            "LengthOutOfBounds",
            "live_check packet_outcomes differs from packet core coverage",
        ),
        "omitted-core-case": (
            ("local_producers", "Q25as", "live_check", "positive_cases"),
            ["framing_short"],
            "live_check positive_cases differs from packet core coverage",
        ),
        "omitted-core-proof-unit": (
            ("local_producers", "Q25as", "live_check", "rocq_units"),
            ["sync_core"],
            "live_check rocq_units differs from packet core coverage",
        ),
        "frontend-replay-omitted": (
            ("local_producers", "Q25at", "live_check", "rocq_verified"),
            False,
            "Q25at has inconsistent Rocq replay status",
        ),
        "frontend-stale-example": (
            ("local_producers", "Q25at", "live_check", "example_sources", "examples/first_slice.hf"),
            "0" * 64,
            "live_check example_sources differs from frontend coverage",
        ),
        "frontend-omitted-equivalence": (
            ("local_producers", "Q25at", "live_check", "equivalence_pairs"),
            ["width_boundaries_and_range"],
            "live_check equivalence_pairs differs from frontend coverage",
        ),
        "frontend-omitted-operators": (
            ("local_producers", "Q25at", "live_check", "partial_word_operators"),
            [],
            "live_check partial_word_operators differs from frontend coverage",
        ),
        "frontend-erasure-mismatch": (
            ("local_producers", "Q25at", "live_check", "proof_erasure_verified"),
            False,
            "live_check proof_erasure_verified differs from frontend coverage",
        ),
        "frontend-omitted-control": (
            ("local_producers", "Q25at", "live_check", "negative_controls"),
            [],
            "live_check negative_controls differs from frontend coverage",
        ),
        "frontend-omitted-theorem": (
            ("local_producers", "Q25at", "live_check", "rocq_theorems"),
            [],
            "live_check rocq_theorems differs from frontend coverage",
        ),
        "frontend-unexpected-axiom": (
            ("local_producers", "Q25at", "live_check", "axioms"),
            ["unexpected"],
            "live_check axioms differs from frontend coverage",
        ),
        "stale-pin": (("git_revision",), previous_rev, "is stale for checkout"),
        "omitted-parser-input": (
            ("source_closure", "tools/toolchain/parser.py"),
            None,
            "source_closure digests do not match checkout",
        ),
        "changed-compiler": (
            (f"{project}_tools", "ccomp", "sha256"),
            "0" * 64,
            f"ccomp SHA-256 changed at {Path(compiler['path'])}: expected {'0' * 64}, got {compiler['sha256']}",
        ),
        "changed-packet-receipt": (
            ("packet_replay", "receipt_sha256"),
            "0" * 64,
            "packet replay receipt or tool identity changed",
        ),
        "omitted-source-proof-audit": (
            ("packet_replay", "source_proof_audit"),
            None,
            "packet replay identity is malformed",
        ),
        "changed-export-count": (
            ("packet_replay", "source_proof_audit", "assumption_exports_count"),
            0,
            "packet replay source proof audit changed",
        ),
        "boolean-solver-trust-count": (
            ("packet_replay", "source_proof_audit", "solver_trusted_count"),
            False,
            "packet replay source proof audit changed",
        ),
        "omitted-classifier-theorem": (
            ("packet_replay", "source_proof_audit", "packet_source_correspondence", "theorems"),
            [],
            "packet replay source proof audit changed",
        ),
        "changed-layout-statement-digest": (
            ("packet_replay", "source_proof_audit", "packet_span_layout", "statements_sha256"),
            "0" * 64,
            "packet replay source proof audit changed",
        ),
        "wrong-carrier-law-count": (
            ("local_producers", "Q25ba", "live_check", "carrier_laws_count"),
            0,
            "Q25ba live_check carrier_laws_count differs from the foundation inventory",
        ),
        "omitted-deployed-claims": (
            ("local_producers", "Q25ba", "live_check", "missing_deployed_claims"),
            [],
            "Q25ba live_check missing_deployed_claims differs from the foundation inventory",
        ),
        "changed-protected-report": (
            ("protected_entry", "report_sha256"),
            "0" * 64,
            "protected entry report identity changed",
        ),
        "unqualified-descriptor-claim": (
            ("deployed_claims", "Q25ba", "entry_descriptor_validity"),
            True,
            "substitutes or alters unqualified deployed claims",
        ),
    }
    controls_dir = lane / "controls"
    controls_dir.mkdir(parents=True, exist_ok=True)

    staged_inputs: list[tuple[str, Path, bytes, str]] = []
    for name, (keys, value, expected) in variants.items():
        candidate = deepcopy(dict(handoff))
        target: Any = candidate
        for key in keys[:-1]:
            target = target[key]
        if value is None:
            del target[keys[-1]]
        else:
            target[keys[-1]] = value
        candidate["manifest_sha256"] = _json_digest(_without(candidate, "manifest_sha256"))
        path = controls_dir / f"handoff-{name}.json"
        raw = _write_json(path, candidate)
        staged_inputs.append((name, path, raw, expected))

    batch_spec = controls_dir / "batch.json"
    _write_json(batch_spec, {name: str(path) for name, path, _, _ in staged_inputs})
    batch_results = _run_holdfast_probe(
        source,
        """
import json, multiprocessing, os, sys
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from toolchain.cli import holdfast_parser

def _verify_one(item):
    name, path_str = item
    out_buf, err_buf = StringIO(), StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        try:
            rc = holdfast_parser.main([sys.argv[2], "--verify", path_str])
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
    return name, {"exit_code": int(rc), "stdout": out_buf.getvalue(), "stderr": err_buf.getvalue()}

spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
workers = min(8, os.cpu_count() or 4, len(spec))
with ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("fork")) as pool:
    results = dict(pool.map(_verify_one, spec.items()))
print(json.dumps(results))
""",
        [str(batch_spec), f"{project}-handoff"],
        env=env,
        timeout=180,
    )

    results: dict[str, dict[str, Any]] = {}
    for name, _, raw, expected in staged_inputs:
        outcome = cast(Mapping[str, Any], batch_results[name])
        rc = int(outcome["exit_code"])
        stdout = str(outcome["stdout"])
        stderr = str(outcome["stderr"])
        combined = stdout + stderr
        _require(
            rc != 0 and expected in combined,
            f"handoff control {name} failed expectations: rc={rc} output={combined}",
        )
        results[name] = {
            "input_sha256": _sha256(raw),
            "exit_code": rc,
            "stdout": stdout,
            "stderr": stderr,
        }
    return results


def _git_changed_files(repo: Path, base_rev: str, target_rev: str) -> list[str]:
    raw = _git(repo, "diff", "--name-only", "-z", "--no-renames", base_rev, target_rev)
    return sorted(name for name in raw.decode("utf-8").split("\0") if name)


def _git_is_ancestor(repo: Path, base_rev: str, target_rev: str) -> bool:
    resolved = str(repo.resolve())
    proc = subprocess.run(
        [
            "git",
            "--no-lazy-fetch",
            "--no-replace-objects",
            "-c",
            f"safe.directory={resolved}",
            "-C",
            resolved,
            "merge-base",
            "--is-ancestor",
            base_rev,
            target_rev,
        ],
        capture_output=True,
        check=False,
        timeout=30,
    )
    return proc.returncode == 0


def _git_oids(repo: Path, revision: str, paths: Iterable[str]) -> dict[str, str | None]:
    """Read literal tree entries, including directories and uninitialized gitlinks."""
    oids: dict[str, str | None] = dict.fromkeys(paths, cast(str | None, None))
    batch: list[str] = []
    size = 0

    def read_batch() -> None:
        raw = _git(repo, "--literal-pathspecs", "ls-tree", "-t", "-z", "--full-tree", revision, "--", *batch)
        wanted = {path.encode("utf-8"): path for path in batch}
        for record in raw.split(b"\0"):
            if record:
                metadata, name = record.split(b"\t", 1)
                if name in wanted:
                    oids[wanted[name]] = metadata.rsplit(b" ", 1)[1].decode("ascii")

    for path in oids:
        # Leave room for command-line quoting and Git's fixed arguments on Windows.
        cost = len(path.encode("utf-8")) + 1
        if batch and size + cost > 8192:
            read_batch()
            batch.clear()
            size = 0
        batch.append(path)
        size += cost
    if batch:
        read_batch()
    return oids


def _resolve_baseline_bundle(
    evidence: Path,
    pin_doc: Mapping[str, Any],
    kind: str,
) -> tuple[str, Path, dict[str, Any], str, str, dict[str, Any]]:
    """Return originating full-replay `(rev, manifest_path, manifest, rel_path, sha256, comparison)`."""
    entry = cast(Mapping[str, str], pin_doc["replays"][kind])
    rel_path = str(entry["path"])
    sha256 = str(entry["sha256"])
    manifest_path = evidence / rel_path
    manifest = _load_bound_json(manifest_path, sha256)
    comp = _bundle_member_json(manifest_path.parent, manifest, "comparison.json")
    rev_key = "producer_revision" if kind == "q25ba" else "holdfast_revision"
    current_rev = str(pin_doc["revision"])
    _require(comp.get(rev_key) == current_rev, f"previous {kind} revision mismatch")

    if comp.get("replay_mode") == "reused":
        reused_from = comp.get("reused_from")
        _require(isinstance(reused_from, Mapping), f"{kind} reused bundle missing reused_from")
        rf_map = cast(Mapping[str, Any], reused_from)
        orig_rev = str(rf_map["revision"])
        orig_rel = str(rf_map["path"])
        orig_sha = str(rf_map["sha256"])
        orig_manifest_path = evidence / orig_rel
        orig_manifest = _load_bound_json(orig_manifest_path, orig_sha)
        orig_comp = _bundle_member_json(orig_manifest_path.parent, orig_manifest, "comparison.json")
        _require(orig_comp.get("replay_mode") != "reused", f"{kind} chained reuse is forbidden: {orig_rel}")
        _require(orig_comp.get(rev_key) == orig_rev, f"{kind} originating revision mismatch")
        return orig_rev, orig_manifest_path, orig_manifest, orig_rel, orig_sha, orig_comp
    return current_rev, manifest_path, manifest, rel_path, sha256, comp


def _q25ba_reuse_check(
    root: Path,
    source: Path,
    pin_doc: Mapping[str, Any],
    target_revision: str,
    compiler: Path,
    simulator_build_dir: Path,
    *,
    fresh: bool,
    allow_gallina_change: bool,
) -> dict[str, Any] | None:
    if fresh or allow_gallina_change:
        return None
    evidence = root / holdfast_pin.EVIDENCE_REL
    baseline_rev, baseline_manifest_path, baseline_manifest, baseline_rel, baseline_sha, baseline_comp = (
        _resolve_baseline_bundle(evidence, pin_doc, "q25ba")
    )
    if (holdfast_handoff_census.requires_representation(target_revision)
            and not holdfast_handoff_census.requires_representation(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_packet_read(target_revision)
            and not holdfast_handoff_census.requires_packet_read(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_packet_decision(target_revision)
            and not holdfast_handoff_census.requires_packet_decision(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_packet_header(target_revision)
            and not holdfast_handoff_census.requires_packet_header(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_rejections(target_revision)
            and not holdfast_handoff_census.requires_rejections(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_operation_coverage(target_revision)
            and not holdfast_handoff_census.requires_operation_coverage(baseline_rev)):
        return None
    if (holdfast_handoff_census.requires_packet_success(target_revision)
            and not holdfast_handoff_census.requires_packet_success(baseline_rev)):
        return None
    for requires in (holdfast_handoff_census.requires_packet_instance,
                     holdfast_handoff_census.requires_packet_execution,
                     holdfast_handoff_census.requires_packet_sentry,
                     holdfast_handoff_census.requires_packet_roundtrip,
                     holdfast_handoff_census.requires_packet_handoff,
                     holdfast_handoff_census.requires_packet_schedule,
                     holdfast_handoff_census.requires_packet_verdict,
                     holdfast_handoff_census.requires_packet_storage,
                     holdfast_handoff_census.requires_packet_owner):
        if requires(target_revision) and not requires(baseline_rev):
            return None
    if not _git_is_ancestor(source, baseline_rev, target_revision):
        return None
    changed = _git_changed_files(source, baseline_rev, target_revision)
    if not q25ba_reuse_eligible(changed):
        return None
    if any(
        baseline_comp.get(flag) is not False
        for flag in ("artifact_accepted", "production_admission", "full_machine_refinement_closed")
    ):
        return None

    baseline_dir = baseline_manifest_path.parent
    if "handoff-verify.json" not in baseline_manifest["files"]:
        return None
    baseline_verify = _bundle_member_json(baseline_dir, baseline_manifest, "handoff-verify.json")
    if baseline_verify.get("git_revision") != baseline_rev or any(
        baseline_verify.get(flag) is not False
        for flag in ("artifact_accepted", "production_admission", "full_machine_refinement_closed")
    ):
        return None
    baseline_handoff = _bundle_member_json(baseline_dir, baseline_manifest, "verifiedos-handoff.json.gz")
    project = holdfast_handoff_census.handoff_project(baseline_rev)
    tools = cast(Mapping[str, Any], baseline_handoff.get(f"{project}_tools", {}))
    simulator = simulator_build_dir / "c_emulator/sail_riscv_sim"
    profile = root / "model/config/verifiedos.json"
    reader = root / "tools/vos/holdfast_packet_entry.py"
    tool_checks = {
        "ccomp": (_sha256_file(compiler), tools.get("ccomp", {}).get("sha256")),
        "simulator": (_sha256_file(simulator), tools.get("simulator", {}).get("sha256")),
        "profile": (_sha256_file(profile), tools.get("profile", {}).get("sha256")),
        "verifiedos_reader": (_sha256_file(reader), baseline_comp.get("verifiedos_reader_sha256")),
    }
    if any(actual != expected for actual, expected in tool_checks.values()):
        return None

    if holdfast_handoff_census.requires_operation_coverage(target_revision):
        try:
            clients = holdfast_readiness.verify_development_clients(
                root, baseline_rev, _bundle_member_bytes(baseline_dir, baseline_manifest, "stage-lowering.json"),
                _bundle_member_bytes(baseline_dir, baseline_manifest, "development-clients.json"),
            )
            if _json_digest(clients) != _json_digest(baseline_comp["readiness_audits"]["development_clients"]):
                return None
        except (OSError, KeyError, TypeError, ValueError):
            return None

    baseline_oids = _git_oids(source, baseline_rev, _Q25BA_FROZEN_GIT_PATHS)
    git_oids = _git_oids(source, target_revision, _Q25BA_FROZEN_GIT_PATHS)
    if baseline_oids != git_oids:
        return None

    return {
        "baseline_rev": baseline_rev,
        "baseline_rel": baseline_rel,
        "baseline_sha": baseline_sha,
        "baseline_comp": baseline_comp,
        "verified_unchanged_inputs": {
            "changed_files_since_baseline": changed,
            "holdfast_git_oids": git_oids,
            "verifiedos_tools_sha256": {name: actual for name, (actual, _) in tool_checks.items()},
        },
    }


_PROOF_PROBE: Final = """
import json, sys
from hashlib import sha256
from pathlib import Path
from toolchain import first_slice, proofenv, solver_ledger
receipt = json.loads(Path(sys.argv[1]).read_bytes())
source = Path(sys.argv[2])
directory = Path(receipt["directory"])
proof = first_slice.PACKET_SOURCE_PROOF
step, = (s for s in receipt["steps"] if Path(s["log"]).name == "PacketSourceCorrespondence.assumptions.log")
ev = proof.evidence(
    first_slice._read_retained_stdout(step).decode("utf-8"),
    (directory / "PacketSourceCorrespondence.kernel.log").read_text(encoding="utf-8"),
    allowed_axioms=(),
)
if ev != receipt["packet_source_correspondence"]:
    raise ValueError("packet source evidence differs from the receipt")
if (directory / "packet_source_correspondence.v").read_bytes() != (source / proof.source).read_bytes():
    raise ValueError("packet source proof differs from the checked source")
if (directory / "PacketSourceCorrespondenceAssumptions.v").read_bytes() != proof.audit().encode("utf-8"):
    raise ValueError("packet source assumptions differ from the generated audit")
solver_ledger.audit_rocqchk_context((directory / "FirstSlice.kernel.log").read_text(encoding="utf-8"), allowed_axioms=())
tools = {"rocq": proofenv.rocq_command(), "rocqchk": proofenv.rocqchk_command()}
print(json.dumps({
    "lock_sha256": sha256((source / "tools/opam/rocq.lock").read_bytes()).hexdigest(),
    "tool_identities": {k: {"command": c, "sha256": sha256(Path(c[0]).read_bytes()).hexdigest()} for k, c in tools.items()},
}))
"""


def _packet_lowering(source: Path, lane: Path, env: Mapping[str, str]) -> tuple[bytes, bytes]:
    """Export the full synchronous lowering and replay its map against the emitted C."""
    variables = dict(env, PYTHONPYCACHEPREFIX=str(lane / "pycache" / "lowering"))
    with tempfile.TemporaryDirectory(dir=lane) as directory:
        snapshot = Path(directory) / "packet-lowering.json"
        emitted = Path(directory) / "packet-full.c"

        def run(command: str, *args: str) -> bytes:
            proc = _run_holdfast_cli(
                source, ["holdfast-parser", command, "examples/first_slice.hf", *args], env=variables,
            )
            _require(proc.returncode == 0, f"{command} failed:\n{proc.stderr}")
            return proc.stdout.encode()

        run("lower-sync", "--output", str(emitted))
        run("inspect-lowering", "--output", str(snapshot))
        result = run("inspect-lowering", "--snapshot", str(snapshot), "--c-source", str(emitted))
        publication = snapshot.read_bytes()
        checked = holdfast_readiness._json_object(snapshot, result, None)
        _require(checked.get("status") == "checked"
                 and _json_digest(checked) == _json_digest(holdfast_readiness._json_object(snapshot, publication, None)),
                 "HoldFast refused or changed the packet lowering snapshot")
        return publication, emitted.read_bytes()


def _development_clients(
    root: Path, source: Path, lane: Path, env: Mapping[str, str], revision: str,
) -> tuple[bytes, bytes]:
    """Run FreeHold's staging and pool comparisons outside the frozen pilot inputs."""
    def run(*args: str) -> bytes:
        proc = _run_holdfast_cli(source, ["holdfast-parser", *args], env=env)
        _require(proc.returncode == 0, f"{args[0]} failed:\n{proc.stdout}\n{proc.stderr}")
        return proc.stdout.encode("utf-8")

    with tempfile.TemporaryDirectory(dir=lane) as directory:
        work = Path(directory)
        generated = work / "stage.c"
        receipt = run("lower-sync", str(root / holdfast_stage.SOURCE), "--output", str(generated))
        observations = holdfast_stage.observe(root, work, receipt, generated.read_bytes(), revision=revision)

        def replay(spec: dict[str, Any]) -> dict[str, Any]:
            path = work / f"{spec['name']}.json"
            original = _write_json(path, spec)
            result = run("check-pool", "--spec", str(path), "--rocq")
            _require(path.read_bytes() == original, "pool specification changed during replay")
            return holdfast_readiness._json_object(path, result, None)

        surface = {}
        if holdfast_handoff_census.requires_packet_owner(revision):
            index = run("parse-native", "--surface-index", str(root / holdfast_stage.SOURCE))
            surface["stage_index"] = holdfast_readiness._json_object(Path("stage-index.json"), index, None)
        specs = holdfast_pool.specs(revision=revision)
        with ThreadPoolExecutor(max_workers=2) as pool:
            reports = list(pool.map(replay, specs))
        return receipt, _write_json(work / "clients.json", {
            "revision": revision, "stage_transcripts_sha256": observations,
            "pool_specs": specs, "pool_reports": reports, **surface,
        })


def _prepared_report(pilot: Path, expected: str, name: str) -> bytes:
    """Read the reviewed report once. The common reader binds it to the live pilot and compiler."""
    path = pilot.parent / name
    _require(path.is_file() and not path.is_symlink(), f"missing or redirected report: {path}")
    raw = path.read_bytes()
    _require(_sha256(raw) == expected, f"prepared {name} digest differs")
    return raw


def replay_q25ba(
    root: Path,
    source: Path,
    build_root: Path,
    pin_doc: Mapping[str, Any],
    target_revision: str,
    lane: Path,
    compiler: Path,
    simulator_build_dir: Path,
    *,
    allow_gallina_change: bool = False,
    fresh: bool = False,
    prepared_pilot: Path | None = None,
    prepared_header_sha256: str | None = None,
    prepared_history_sha256: str | None = None,
    prepared_clight: Mapping[str, bytes] | None = None,
    reuse_ctx: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], list[retained_evidence.Member]]:
    """Run HoldFast Q25ba packet-validator and protected-entry development replay."""
    evidence = root / holdfast_pin.EVIDENCE_REL
    q25ba_entry = cast(Mapping[str, str], pin_doc["replays"]["q25ba"])
    previous_rev = str(pin_doc["revision"])

    q_lane = lane / "q25ba"
    out_dir = q_lane / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    vos_env = _holdfast_env(q_lane, include_vos_vars=False)

    def _run_vos_holdfast_tests() -> tuple[dict[str, int], str]:
        mod_env = dict(vos_env)
        mod_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "vos-holdfast")
        vos_proc = subprocess.run(
            [sys.executable, "-B", "tools/run.py", "test", "--only", "holdfast"],
            cwd=root, env=mod_env, capture_output=True, text=True, timeout=300, check=False,
        )
        vos_log = vos_proc.stdout + vos_proc.stderr
        _require(
            vos_proc.returncode == 0 and "the tools behave as their tests hold them to." in vos_log,
            f"FreeHold holdfast tests failed:\n{vos_log}",
        )
        counts = dict(re.findall(r"^ok (test_\w+): (\d+) case\(s\)$", vos_log, re.MULTILINE))
        _require(
            {"test_holdfast_packet_entry", "test_holdfast_q25ba"} <= set(counts),
            f"missing FreeHold holdfast test modules: {counts}",
        )
        return {k: int(v) for k, v in counts.items()}, vos_log

    if reuse_ctx is None and not fresh and not allow_gallina_change and prepared_pilot is None:
        reuse_ctx = _q25ba_reuse_check(
            root, source, pin_doc, target_revision, compiler, simulator_build_dir,
            fresh=fresh, allow_gallina_change=allow_gallina_change,
        )

    if reuse_ctx is not None:
        baseline_rev = str(reuse_ctx["baseline_rev"])
        baseline_rel = str(reuse_ctx["baseline_rel"])
        baseline_sha = str(reuse_ctx["baseline_sha"])
        baseline_comp = cast(Mapping[str, Any], reuse_ctx["baseline_comp"])
        _log(f"q25ba: inputs unchanged since {baseline_rev[:7]}; reusing verified baseline + running FreeHold tests")
        counts, vos_log = _run_vos_holdfast_tests()
        focused_cases = dict(cast(Mapping[str, int], baseline_comp["focused_test_cases"]))
        focused_cases["verifiedos-holdfast"] = sum(counts.values())
        focused_text = (
            f"HoldFast focused test counts reused from verified full baseline {baseline_rev[:7]} "
            f"({baseline_rel}, SHA256 {baseline_sha})\n\n"
            f"verifiedos-holdfast\n{vos_log}"
        )
        comparison: dict[str, Any] = {
            "scope": "pinned HoldFast packet-validator and protected-entry development replay",
            "replay_mode": "reused",
            "reused_from": {
                "revision": baseline_rev,
                "path": baseline_rel,
                "sha256": baseline_sha,
            },
            "verified_unchanged_inputs": reuse_ctx["verified_unchanged_inputs"],
            "driver_path": "tools/vos/holdfast_pin_replay.py",
            "driver_sha256": _sha256_file(root / "tools/vos/holdfast_pin_replay.py"),
            "producer_revision": target_revision,
            "previous_revision": previous_rev,
            "previous_manifest_sha256": q25ba_entry["sha256"],
            "verifiedos_base_revision": _git(root, "rev-parse", "HEAD").decode("utf-8").strip(),
            "verifiedos_reader_sha256": _sha256_file(root / "tools/vos/holdfast_packet_entry.py"),
            "qualification_sha256": baseline_comp["qualification_sha256"],
            "gallina_sha256": baseline_comp["gallina_sha256"],
            "gallina_unchanged": True,
            "source_closure_count": baseline_comp["source_closure_count"],
            "local_producer_count": baseline_comp["local_producer_count"],
            "source_proof_audit": baseline_comp["source_proof_audit"],
            "packet_foundation_inventory": baseline_comp["packet_foundation_inventory"],
            "matching_protected_entry_fields": baseline_comp["matching_protected_entry_fields"],
            "bound_missing_deployed_evidence": baseline_comp["bound_missing_deployed_evidence"],
            "focused_test_cases": focused_cases,
            "focused_test_findings": {},
            "release_closure_cases": baseline_comp["release_closure_cases"],
            "release_closure_test_log_sha256": baseline_comp["release_closure_test_log_sha256"],
            "proof_toolchain": baseline_comp["proof_toolchain"],
            "matching_assumption_logs": baseline_comp["matching_assumption_logs"],
            "first_slice_proof_exports": baseline_comp["first_slice_proof_exports"],
            "solver_trusted_axioms": baseline_comp["solver_trusted_axioms"],
            "layout_and_guard_theorems": baseline_comp["layout_and_guard_theorems"],
            "source_classifier": baseline_comp["source_classifier"],
            "matched_codegen_sha256": baseline_comp["matched_codegen_sha256"],
            "matching_generated_parser_sha256": baseline_comp["matching_generated_parser_sha256"],
            "parser_executable_sha256": baseline_comp["parser_executable_sha256"],
            "matching_compcert_assembly_sha256": baseline_comp["matching_compcert_assembly_sha256"],
            "matching_compcert_clight_sha256": baseline_comp["matching_compcert_clight_sha256"],
            "matching_sail_trace_digest": baseline_comp["matching_sail_trace_digest"],
            "matching_elf_sha256": baseline_comp["matching_elf_sha256"],
            "matched_base_target_calls": baseline_comp["matched_base_target_calls"],
            "matched_perturbed_target_calls": baseline_comp["matched_perturbed_target_calls"],
            "portable_handoff_verification": baseline_comp["portable_handoff_verification"],
            "live_producers": baseline_comp["live_producers"],
            "artifact_accepted": False,
            "production_admission": False,
            "full_machine_refinement_closed": False,
        }
        comp_path = out_dir / "comparison.json"
        _write_json(comp_path, comparison)
        focused_path = out_dir / "focused-tests.txt"
        focused_path.write_bytes(focused_text.encode("utf-8"))
        return comparison, [
            retained_evidence.Member(comp_path, "comparison.json"),
            retained_evidence.Member(focused_path, "focused-tests.txt"),
        ]

    baseline_rev, prev_manifest_path, prev_manifest, _, _, _ = _resolve_baseline_bundle(
        evidence, pin_doc, "q25ba",
    )
    prev_dir = prev_manifest_path.parent
    previous_receipt = _bundle_member_json(prev_dir, prev_manifest, "qualification.json.gz")
    previous_protected = _bundle_member_json(prev_dir, prev_manifest, "protected-entry-report.json")

    env = _holdfast_env(
        q_lane,
        build_root=build_root,
        simulator_build_dir=simulator_build_dir,
        model_dir=root / "model",
    )

    _log("q25ba: running first-slice, protected-entry, handoff producers, focused modules, and release maintenance in parallel")
    case_re = re.compile(
        r"^(\d+) case\(s\) run; 0 slow case\(s\) skipped; 0 case\(s\) skipped for unavailable lanes\.$",
        re.MULTILINE,
    )

    def _run_q25ba_module(mod: str) -> tuple[str, int, str]:
        mod_env = dict(env)
        mod_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / mod)
        jobs = "6" if mod in _HEAVY_Q25BA_MODULES else "2"
        t_proc = _run_holdfast_cli(source, ["test", "--jobs", jobs, "--only", mod], env=mod_env, timeout=1800)
        log = t_proc.stdout + t_proc.stderr
        _require(
            t_proc.returncode == 0 and "the tools behave as their tests hold them to." in log,
            f"HoldFast focused test {mod} failed:\n{log}",
        )
        match = case_re.search(log)
        _require(match is not None, f"{mod}: missing clean case summary in log:\n{log}")
        return mod, int(cast(re.Match[str], match).group(1)), f"{mod}\n{log}"

    def _prepare_pilot() -> Path:
        if prepared_pilot is not None:
            return prepared_pilot.resolve(strict=True)
        directory = Path(tempfile.mkdtemp(prefix="pilot-", dir=q_lane)) / "review"
        pilot_env = dict(env)
        pilot_env.setdefault("HOLDFAST_Q39_SWITCH", str(proofenv.build_root() / _Q39_SWITCH))
        proc = _run_holdfast_cli(
            source, ["holdfast-parser", "prepare-freehold", "--ccomp", str(compiler),
                     "--base", baseline_rev, "--output", str(directory)], env=pilot_env, timeout=1800,
        )
        _require(proc.returncode == 0, f"prepare-freehold failed:\n{proc.stdout}\n{proc.stderr}")
        return directory

    def _run_artifact(path: str, prefix: str, name: str, digest: str) -> Path:
        artifact = Path(path).resolve(strict=True)
        _require(artifact.parent.parent == (build_root / "holdfast-first-slice").resolve()
                 and artifact.parent.name.startswith(prefix) and artifact.name == name
                 and _sha256(artifact.read_bytes()) == digest, f"unexpected pilot run artifact: {path}")
        return artifact

    def _run_histories() -> tuple[Path, bytes, dict[str, Any]]:
        if prepared_history_sha256 is None:
            proc = _run_holdfast_cli(
                source, ["holdfast-parser", "packet-protected-entry", "--ccomp", str(compiler), "--all-exits"],
                env=env, timeout=1800,
            )
            _require(proc.returncode == 0, f"protected packet histories failed: {proc.stderr}")
            raw = proc.stdout.encode("utf-8")
        else:
            if prepared_pilot is None:
                raise ValueError("prepared histories require the original pilot")
            raw = _prepared_report(prepared_pilot.resolve(strict=True), prepared_history_sha256, "protected-history.json")
        report = holdfast_readiness._json_object(Path("protected-history.json"), raw, None)
        path = _run_artifact(str(Path(report["directory"]) / "report.json"),
                             "protected-entry-", "report.json", _sha256(raw))
        return path.parent, raw, report

    def _run_core() -> subprocess.CompletedProcess[str]:
        c_env = dict(env)
        c_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "core")
        proc = _run_holdfast_cli(
            source, ["holdfast-parser", "check-core-soundness", "--packet-validator"], env=c_env,
        )
        _require(proc.returncode == 0, f"check-core-soundness failed:\n{proc.stdout}\n{proc.stderr}")
        return proc

    def _run_frontend() -> subprocess.CompletedProcess[str]:
        fe_env = dict(env)
        fe_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "frontend")
        proc = _run_holdfast_cli(
            source, ["holdfast-parser", "check-frontend-correspondence", "--ccomp", str(compiler)], env=fe_env,
        )
        _require(proc.returncode == 0, f"check-frontend-correspondence failed:\n{proc.stdout}\n{proc.stderr}")
        return proc

    def _run_release_maint() -> tuple[int, str]:
        rm_env = dict(env)
        rm_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "release-maint")
        proc = _run_holdfast_cli(
            source, ["test", "--jobs", "6", "--require-toolchain", "--only", "test_holdfast_release_maintenance"],
            env=rm_env, timeout=600,
        )
        rel_log = proc.stdout + proc.stderr
        _require(
            proc.returncode == 0 and "the tools behave as their tests hold them to." in rel_log,
            f"test_holdfast_release_maintenance failed:\n{rel_log}",
        )
        rel_match = case_re.search(rel_log)
        _require(rel_match is not None, f"test_holdfast_release_maintenance: missing clean case summary in log:\n{rel_log}")
        return int(cast(re.Match[str], rel_match).group(1)), rel_log

    # Match modules by substring and keep the longest groups first.
    project = holdfast_handoff_census.handoff_project(target_revision)
    handoff_command = f"{project}-handoff"
    focused_modules = (
        *_Q25BA_FOCUSED_MODULES,
        f"test_holdfast_{project}",
        *(["test_holdfast_native_parser"] if holdfast_handoff_census.requires_packet_owner(target_revision) else []),
        *(mod for mod in _Q25BA_OPTIONAL_FOCUSED_MODULES if (source / "tools" / "tests" / f"{mod}.py").is_file()),
    )
    ordered_mods = [
        *(m for m in focused_modules if m in _HEAVY_Q25BA_MODULES),
        *(m for m in focused_modules if m not in _HEAVY_Q25BA_MODULES),
    ]
    sim_path = simulator_build_dir / "c_emulator/sail_riscv_sim"
    has_entry_audit = (source / "tools/toolchain/packet_entry_audit.py").is_file()
    has_source_core = (source / "tools/toolchain/packet_source_core.py").is_file()
    has_smt_trial = (source / "tools/toolchain/smt_trial.py").is_file()

    def _run_entry_audit(local: Mapping[str, str]) -> tuple[dict[str, Any], bytes] | None:
        if not has_entry_audit:
            return None
        ea_env = dict(local)
        profile_path = Path(local["VOS_MODEL"]) / "config/verifiedos.json"
        ea_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "entry-audit")
        # The compiler-backed audit needs HoldFast's component export localization.
        ccomp_args = ["--ccomp", str(compiler)] if _git_is_ancestor(
            source, _COMPILER_BACKED_ENTRY_AUDIT, target_revision,
        ) else []
        proc = _run_holdfast_cli(
            source,
            [
                "holdfast-parser",
                "audit-packet-entry",
                "--simulator",
                str(sim_path),
                "--profile",
                str(profile_path),
                *ccomp_args,
                *(["--all-branches"] if holdfast_handoff_census.requires_packet_storage(target_revision) else []),
            ],
            env=ea_env,
            timeout=900,
        )
        _require(proc.returncode == 0, f"audit-packet-entry failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(proc.stdout), proc.stdout.encode("utf-8")

    def _run_source_core() -> tuple[dict[str, Any], bytes] | None:
        if not has_source_core:
            return None
        sc_env = dict(env)
        sc_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "source-core")
        proc = _run_holdfast_cli(source, ["holdfast-parser", "check-packet-source-core"], env=sc_env, timeout=1800)
        _require(proc.returncode == 0, f"check-packet-source-core failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(proc.stdout), proc.stdout.encode("utf-8")

    def _run_smt_trial() -> tuple[dict[str, Any], bytes] | None:
        if not has_smt_trial:
            return None
        st_env = dict(env)
        st_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "smt-trial")
        proc = _run_holdfast_cli(source, ["holdfast-parser", "smt-trial", "--qualify"], env=st_env, timeout=600)
        _require(proc.returncode == 0, f"smt-trial --qualify failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(proc.stdout), proc.stdout.encode("utf-8")

    instance = holdfast_handoff_census.requires_packet_instance(target_revision)
    with ThreadPoolExecutor(max_workers=12) as pool:
        f_histories = pool.submit(_run_histories) if instance else None
        f_pilot = pool.submit(_prepare_pilot)
        f_core = pool.submit(_run_core)
        f_fe = pool.submit(_run_frontend)
        f_source_core = pool.submit(_run_source_core)
        f_smt_trial = pool.submit(_run_smt_trial)
        f_rel = pool.submit(_run_release_maint)
        f_vos = pool.submit(_run_vos_holdfast_tests)
        f_clients = (pool.submit(_development_clients, root, source, q_lane, env, target_revision)
                     if holdfast_handoff_census.requires_operation_coverage(target_revision) else None)
        # The source-core tests and live handoff check the same large Rocq
        # context. Let its producer fill the checked cache before they start.
        source_core_res = f_source_core.result()
        with ThreadPoolExecutor(max_workers=3) as mod_pool:
            mod_fut_map = {mod: mod_pool.submit(_run_q25ba_module, mod) for mod in ordered_mods}
            pilot_dir = f_pilot.result()
        portable_dir = pilot_dir / "handoff"
        _log(f"q25ba: checking prepared pilot at {pilot_dir}")
        handoff_path = portable_dir / "handoff.json"
        handoff_raw = handoff_path.read_bytes()
        review = (pilot_dir / "review.json").read_bytes()
        decision = (pilot_dir / "packet-decision.json").read_bytes()
        previous = _bundle_member_json(prev_dir, prev_manifest, "verifiedos-handoff.json.gz")
        index = holdfast_pilot.verify(review, handoff_raw, decision, previous, directory=pilot_dir)
        _require(index["git_revision"] == target_revision, "pilot revision differs from requested pin")
        handoff = json.loads(handoff_raw)
        receipt_path = _run_artifact(
            handoff["packet_replay"]["receipt"], "slice-", "attempt.json", index["receipt_sha256"],
        )
        protected_report_path = _run_artifact(
            handoff["protected_entry"]["report"], "protected-entry-", "report.json",
            index["protected_entry"]["report_sha256"],
        )
        receipt_raw = receipt_path.read_bytes()
        receipt = json.loads(receipt_raw)
        if holdfast_handoff_census.requires_packet_sentry(target_revision):
            holdfast_q25ba.validate_packet_inputs(handoff, receipt)
        # Local receipt checks bind absolute paths. Portable checks still use the lane's own model.
        local_env = dict(env)
        if prepared_pilot is not None:
            local_env["VOS_MODEL"] = str(holdfast_pilot.receipt_model(root, receipt))
        f_entry_audit = pool.submit(_run_entry_audit, local_env)

        def _run_verify() -> tuple[dict[str, Any], bytes]:
            v_env = dict(local_env)
            v_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "verify")
            proc = _run_holdfast_cli(
                source, ["holdfast-parser", handoff_command, "--verify", str(handoff_path)], env=v_env,
            )
            _require(proc.returncode == 0, f"{handoff_command} --verify failed:\n{proc.stdout}\n{proc.stderr}")
            return json.loads(proc.stdout), proc.stdout.encode("utf-8")

        def _run_portable() -> dict[str, Any] | None:
            p_env = dict(env)
            p_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "portable")
            portable_check = _run_holdfast_cli(
                source,
                [
                    "holdfast-parser",
                    handoff_command,
                    "--verify",
                    str(portable_dir),
                    "--ccomp",
                    str(compiler),
                ],
                env=p_env,
            )
            _require(portable_check.returncode == 0, f"portable handoff verify failed:\n{portable_check.stdout}\n{portable_check.stderr}")
            portable_doc = json.loads(portable_check.stdout)
            _require(
                portable_doc.get("status") == "matched"
                and portable_doc.get("git_revision") == target_revision
                and portable_doc.get("artifact_accepted") is False
                and portable_doc.get("production_admission") is False,
                f"unexpected portable handoff verification result: {portable_doc}",
            )
            return {
                "status": portable_doc["status"],
                "git_revision": portable_doc["git_revision"],
                "proof_replayed": portable_doc["packet_replay"]["proof_replayed"],
                "receipt_sha256": portable_doc["packet_replay"]["receipt_sha256"],
            }

        def _run_bindings() -> tuple[dict[str, Any], bytes]:
            b_env = dict(local_env)
            b_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "bindings")
            proc = _run_holdfast_cli(
                source, ["holdfast-parser", "first-slice-bindings", str(receipt_path)], env=b_env,
            )
            _require(proc.returncode == 0, f"first-slice-bindings failed:\n{proc.stdout}\n{proc.stderr}")
            return json.loads(proc.stdout), proc.stdout.encode("utf-8")

        def _run_proof_probe() -> dict[str, Any]:
            pr_env = dict(local_env)
            pr_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / "proof-probe")
            return _run_holdfast_probe(
                source,
                _PROOF_PROBE,
                [str(receipt_path), str(source)],
                env=pr_env,
            )

        header_command = "check-packet-instance" if instance else "check-packet-header"

        def _run_clight(command: str) -> bytes:
            if command == header_command and prepared_header_sha256 is not None:
                return _prepared_report(pilot_dir, prepared_header_sha256, "packet-header.json")
            if prepared_clight is not None and command != header_command:
                return prepared_clight[command]
            clight_env = dict(local_env)
            clight_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "pycache" / command)
            # The immutable switch lives outside the isolated HoldFast build root.
            clight_env.setdefault("HOLDFAST_Q39_SWITCH", str(proofenv.build_root() / _Q39_SWITCH))
            proc = _run_holdfast_cli(
                source, ["holdfast-parser", command, str(receipt_path), "--ccomp", str(compiler)],
                env=clight_env, timeout=1800,
            )
            _require(proc.returncode == 0, f"{command} failed:\n{proc.stdout}\n{proc.stderr}")
            return proc.stdout.encode("utf-8")

        f_clight = (pool.submit(_run_clight, "check-packet-clight")
                    if holdfast_handoff_census.requires_clight(target_revision) else None)
        f_representation = (pool.submit(_run_clight, "check-packet-representation")
                            if holdfast_handoff_census.requires_representation(target_revision) else None)
        f_read = (pool.submit(_run_clight, "check-packet-read")
                  if holdfast_handoff_census.requires_packet_read(target_revision) else None)
        need_loop = holdfast_handoff_census.requires_packet_loop(target_revision)
        f_caller = pool.submit(_run_clight, "check-packet-caller") if need_loop else None
        f_loop = pool.submit(_run_clight, "check-packet-loop") if need_loop else None
        f_header = (pool.submit(_run_clight, header_command)
                    if holdfast_handoff_census.requires_packet_header(target_revision) else None)
        f_lowering = pool.submit(_packet_lowering, source, q_lane, env)
        f_verify = pool.submit(_run_verify)
        f_portable = pool.submit(_run_portable)
        f_bindings = pool.submit(_run_bindings)
        f_probe = pool.submit(_run_proof_probe)
        f_controls = pool.submit(_check_q25ba_refusals, source, handoff, previous_rev, q_lane, local_env)

        core_proc = f_core.result()
        core = json.loads(core_proc.stdout)
        frontend_proc = f_fe.result()
        frontend = json.loads(frontend_proc.stdout)
        release_closure_cases, rel_log = f_rel.result()
        counts, vos_log = f_vos.result()
        module_results = [mod_fut_map[mod].result() for mod in focused_modules]

        entry_audit_res = f_entry_audit.result()
        smt_trial_res = f_smt_trial.result()
        verified, verify_raw = f_verify.result()
        portable_summary = f_portable.result()
        bindings, bindings_raw = f_bindings.result()
        probe = f_probe.result()
        controls = f_controls.result()

    focused_cases = _focused_counts(module_results)
    focused_sections: list[str] = [section for _, _, section in module_results]
    focused_cases["verifiedos-holdfast"] = sum(counts.values())
    focused_sections.append(f"verifiedos-holdfast\n{vos_log}")

    # Validate bindings, proof honesty, and receipt continuity.
    _require(bindings.get("status") == "matched" and bindings.get("receipt_sha256") == _sha256(receipt_raw), "bindings mismatch")
    holdfast_q25ba.validate_missing_deployed_evidence(bindings, receipt)
    holdfast_q25ba._validate_proof_honesty(receipt, "current first slice")
    _require(
        previous_receipt["producer_revision"] == baseline_rev and receipt["producer_revision"] == target_revision,
        "first-slice producer revision mismatch",
    )
    codegen_fields = (
        "source_sha256",
        "lowered_c_sha256",
        "statements_sha256",
    )
    effect_syntax = (baseline_rev, target_revision) in _REVIEWED_SYNTAX_DIGESTS
    digest_fields = (*codegen_fields, "gallina_sha256") if effect_syntax or not allow_gallina_change else codegen_fields
    codegen_changes = _check_effect_syntax_digests(
        baseline_rev, target_revision,
        {field: previous_receipt[field] for field in digest_fields},
        {field: receipt[field] for field in digest_fields},
    )
    _require(receipt["negative_controls_count"] == previous_receipt["negative_controls_count"],
             "first-slice negative_controls_count drifted")

    if effect_syntax or not allow_gallina_change:
        _require(
            receipt["assumption_exports_count"] == previous_receipt["assumption_exports_count"],
            "first-slice assumption_exports_count drifted",
        )
    else:
        _require(
            int(receipt["assumption_exports_count"]) >= int(previous_receipt["assumption_exports_count"]),
            "first-slice assumption_exports_count shrank unexpectedly",
        )

    parser_out = cast(Mapping[str, str], receipt["parser_outputs"])
    old_parser_out = cast(Mapping[str, str], previous_receipt["parser_outputs"])
    gen_parser = _without(parser_out, "holdfast-parser")
    old_gen_parser = _without(old_parser_out, "holdfast-parser")
    parser_changes = _check_generated_parser_digests(baseline_rev, target_revision, old_gen_parser, gen_parser)
    parser_bin = Path(str(receipt["parser"]["directory"])) / "holdfast-parser"
    _require(_sha256_file(parser_bin) == parser_out["holdfast-parser"], "parser binary digest mismatch")

    layout = receipt["packet_span_layout"]
    _require(len(layout["theorems"]) == 19, "expected 19 layout theorems")
    for field in ("theorems", "statements_sha256"):
        _require(layout[field] == previous_receipt["packet_span_layout"][field], f"layout {field} drifted")

    classifier = receipt["packet_source_correspondence"]
    _require(
        classifier["theorems"] == list(holdfast_q25ba.classifier_theorems(target_revision)),
        f"unexpected classifier theorems: {classifier['theorems']}",
    )

    target_cs, old_cs = receipt["compcert_sail"], previous_receipt["compcert_sail"]
    for field in (
        "available", "interp_exit_code", "sail_verdict", "sail_cap_roundtrip",
        "clight_sha256", "asm_sha256", "sail_records", "sail_trace_digest", "perturbed_controls",
    ):
        _require(target_cs[field] == old_cs[field], f"compcert_sail.{field} drifted")
    _require(
        target_cs["available"] and target_cs["interp_exit_code"] == 0 and target_cs["sail_verdict"] == "pass",
        "compcert_sail target check failed",
    )

    _require(
        {k: _without(v, "process") for k, v in receipt["purecap_cheri_runs"].items()}
        == {k: _without(v, "process") for k, v in previous_receipt["purecap_cheri_runs"].items()},
        "purecap_cheri_runs drifted",
    )
    execution_inputs = {k: v["sha256"] for k, v in receipt["execution_inputs"]["files"].items()}
    prior_execution_inputs = {k: v["sha256"] for k, v in previous_receipt["execution_inputs"]["files"].items()}
    compiler_change = _compare_compiler(prior_execution_inputs["ccomp"], execution_inputs["ccomp"])
    python_change = _compare_execution_inputs(baseline_rev, target_revision, prior_execution_inputs, execution_inputs)
    calls = {k: v["calls"] for k, v in receipt["target_entry_observations"].items()}
    prior_calls = {k: v["calls"] for k, v in previous_receipt["target_entry_observations"].items()}
    _require(calls == prior_calls, "target_entry_observations calls drifted")

    elf_digests = _relative_elf_hashes(receipt)
    _require(len(elf_digests) == 14 and elf_digests == _relative_elf_hashes(previous_receipt), "ELF digests drifted")
    receipt_dir = Path(str(receipt["directory"]))
    for rel_elf, expected_sha in elf_digests.items():
        _require(_sha256_file(receipt_dir / rel_elf) == expected_sha, f"ELF digest mismatch: {rel_elf}")

    matching_logs: dict[str, str] = {}
    assumption_changes = {}
    for stem in ("FirstSlice", "PacketSourceCorrespondence", "PacketSpanLayout"):
        fname = f"{stem}.assumptions.log"
        cur_bytes = (receipt_dir / fname).read_bytes()
        prev_bytes = _bundle_member_bytes(prev_dir, prev_manifest, f"{fname}.gz")
        if stem == "FirstSlice" and effect_syntax:
            assumption_changes = _check_effect_syntax_digests(
                baseline_rev, target_revision, {fname: _sha256(prev_bytes)}, {fname: _sha256(cur_bytes)},
            )
        elif stem == "FirstSlice" and allow_gallina_change and receipt["gallina_sha256"] != previous_receipt["gallina_sha256"]:
            cur_text = cur_bytes.decode("utf-8")
            _require("Axioms:" not in cur_text, f"{fname} introduced an unexpected Axiom")
            _require(
                cur_text.count("Closed under the global context") >= int(receipt["assumption_exports_count"]),
                f"{fname} missing expected closed theorem count",
            )
        elif stem == "PacketSourceCorrespondence" and (baseline_rev, target_revision) == holdfast_q25ba.FRAME_PROOF_TRANSITION:
            holdfast_q25ba.validate_classifier_frame_extension(
                baseline_rev, target_revision,
                _sha256(_git(source, "show", f"{target_revision}:tools/rocq/packet_source_correspondence.v")),
                previous_receipt, receipt, prev_bytes, cur_bytes,
            )
            assumption_changes[fname] = {
                "previous_sha256": _sha256(prev_bytes), "current_sha256": _sha256(cur_bytes),
            }
        else:
            _require(cur_bytes == prev_bytes, f"assumption log drifted: {fname}")
        if cur_bytes == prev_bytes:
            matching_logs[fname] = _sha256(cur_bytes)

    # Check handoff & source closure & live Q25as / Q25at producers.
    for flag in ("artifact_accepted", "production_admission", "full_machine_refinement_closed"):
        _require(verified[flag] is False, f"verified handoff {flag} must be False")
    _require(
        verified["status"] == "matched"
        and verified["git_revision"] == target_revision
        and verified["source_closure_count"] == len(handoff["source_closure"])
        and verified["local_producer_count"] == len(handoff["local_producers"])
        and verified["blocking_dependencies_count"] == len(handoff["blocking_dependencies"])
        and verified["packet_replay"] == handoff["packet_replay"]
        and verified["packet_replay"]["receipt_sha256"] == _sha256(receipt_raw)
        and verified["packet_replay"]["proof_replayed"] is False,
        "handoff verification invariants failed",
    )
    tracked_hf = set(_git(source, "ls-files", "-z").decode("utf-8").split("\0")[:-1])
    committed_hf = set(_git(source, "ls-tree", "-r", "-z", "--name-only", target_revision).decode("utf-8").split("\0")[:-1])
    _require(tracked_hf == committed_hf, "HoldFast indexed paths differ from the selected committed tree")
    _require(set(handoff["source_closure"]) == tracked_hf, "handoff source_closure disagrees with git ls-files")
    for rel_path, expected_sha in handoff["source_closure"].items():
        _require(_sha256_file(source / rel_path) == expected_sha, f"source_closure digest mismatch: {rel_path}")
    holdfast_readiness.verify_handoff_payload(handoff, expected_revision=target_revision, core_report=core)
    copy_live = handoff["local_producers"]["Q25bb"]["live_check"]
    if copy_live.get("check") == "copy-service-source-laws":
        _require(verified.get("copy_service_source_laws") == copy_live,
                 "verified copy-service source-law coverage differs from the retained handoff")

    protected_raw = protected_report_path.read_bytes()
    protected = json.loads(protected_raw.decode("utf-8"))
    inventory = receipt["inventory"]
    _require(
        handoff["local_producers"]["Q25ba"]["live_check"] == {
            "ran": True,
            "accepted": False,
            "check": "foundation-inventory",
            "carrier_laws_count": len(inventory["carrier_laws"]),
            "missing_deployed_claims": sorted(inventory["missing_deployed_evidence"]),
        },
        "Q25ba foundation-inventory live_check mismatch",
    )
    _require(
        all(val is False for client in verified["deployed_claims"].values() for val in client.values())
        and {"Q39", "M7.1"} <= handoff["blocking_dependencies"].keys()
        and verified["scope"] == handoff["scope"] == f"holdfast-{project}-handoff-v1"
        and set(verified[f"{project}_tools"]) == {"ccomp", "simulator", "profile"}
        and bindings["protected_component_sha256"] == protected["component_sha256"]
        and verified["protected_entry"] == handoff["protected_entry"]
        and verified["protected_entry"]["report_sha256"] == _sha256(protected_raw)
        and _json_digest(verified["packet_replay"]["source_proof_audit"]) == _json_digest(bindings["source_proof_audit"]),
        "handoff deployed_claims, tools, or protected_entry binding mismatch",
    )
    _require(
        protected["producer_revision"] == target_revision
        and previous_protected["producer_revision"] == baseline_rev,
        "protected entry revision mismatch",
    )
    independent_protected = holdfast_packet_entry.replay(
        protected_report_path, verified["protected_entry"]["report_sha256"], target_revision,
    )
    compiler_logs = holdfast_packet_entry.verify_compiler_process_logs(
        protected, lambda name: (protected_report_path.parent / "compiler" / name).read_bytes(),
    )
    _require(
        verified["protected_entry_scope"] == dict(protected["execution_scope"], validation="retained-trace-replay"),
        "protected_entry_scope mismatch",
    )
    protected_matches: dict[str, dict[str, str]] = {}
    gzip_members: list[tuple[str, bytes, str]] = []
    independent_cases = cast(Mapping[str, Mapping[str, Any]], independent_protected["cases"])
    for case_name, cur_case in protected["cases"].items():
        fields = ("assembly_sha256", "elf_sha256", "normalized_trace_digest")
        protected_matches[case_name] = {f: cur_case[f] for f in fields}
        _require(
            independent_cases[case_name]["outcome"] == cur_case["outcome"],
            f"protected case {case_name} outcome mismatch",
        )
        for f in fields:
            _require(cur_case[f] == previous_protected["cases"][case_name][f], f"protected {case_name}.{f} drifted")
        trace_raw = protected_report_path.with_name(f"{case_name}.sail.log").read_bytes()
        previous_raw = _bundle_member_bytes(prev_dir, prev_manifest, f"{case_name}.sail.log.gz")
        _require(
            holdfast_readiness.protected_trace_records(case_name, cur_case, trace_raw)
            == holdfast_readiness.protected_trace_records(case_name, previous_protected["cases"][case_name], previous_raw),
            f"protected {case_name} normalized Sail records drifted",
        )
        gzip_members.append((f"{case_name}.sail.log.gz", gzip.compress(trace_raw, mtime=0), "gzip"))

    _require(core["accepted"] is True and core["rocq_verified"] is True and core["proof_erasure_verified"] is True, "core soundness failed")
    _require(frontend["item"] == "Q25at" and frontend["accepted"] is True and frontend["rocq_verified"] is True and frontend["axioms"] == [], "frontend correspondence failed")

    readiness_audits: dict[str, Any] = {}
    snapshot, emitted = f_lowering.result()
    readiness_audits["packet_lowering"] = holdfast_frontend.verify_lowering(
        frontend, snapshot, emitted, handoff, receipt,
    )
    extra_audit_files: list[tuple[str, bytes, str]] = [
        ("pilot-review.json", review, "identity"),
        ("packet-lowering.json.gz", gzip.compress(snapshot, mtime=0), "gzip"),
        ("packet-full.c.gz", gzip.compress(emitted, mtime=0), "gzip"),
    ]
    if f_clients is not None:
        stage_receipt, clients = f_clients.result()
        readiness_audits["development_clients"] = holdfast_readiness.verify_development_clients(
            root, target_revision, stage_receipt, clients,
        )
        extra_audit_files.extend((("stage-lowering.json", stage_receipt, "identity"),
                                  ("development-clients.json", clients, "identity")))
    if f_clight is not None:
        clight_raw = f_clight.result()
        dump = (receipt_dir / "first_slice/first_slice.light.c").read_bytes()
        representation = f_representation.result() if f_representation is not None else None
        read = f_read.result() if f_read is not None else None
        caller = f_caller.result() if f_caller is not None else None
        loop = f_loop.result() if f_loop is not None else None
        header = f_header.result() if f_header is not None else None
        readiness_audits["packet_clight"] = holdfast_readiness.verify_packet_clight(
            clight_raw, dump, receipt, handoff, representation, read, caller, loop, decision, header,
        )
        for name, raw in (("representation", representation), ("read", read), ("caller", caller),
                          ("loop", loop), ("decision", decision), ("header", header)):
            if raw is not None:
                extra_audit_files.append((f"packet-{name}.json", raw, "identity"))
        extra_audit_files.extend((
            ("packet-clight.json", clight_raw, "identity"),
            ("first_slice.light.c.gz", gzip.compress(dump, mtime=0), "gzip"),
        ))
    if entry_audit_res is not None:
        ea_doc, ea_raw = entry_audit_res
        entry_tools = holdfast_readiness._verify_entry_tools(handoff, handoff[f"{project}_tools"], target_revision)
        if entry_tools is not None:
            holdfast_readiness.verify_audit_tools(ea_doc, entry_tools, verified, project, handoff["manifest_sha256"])
        _require(
            ea_doc.get("schema") == 1
            and ea_doc.get("item") == "Q25ap"
            and ea_doc.get("production_admission") is False
            and ea_doc.get("sail_executed") is True
            and isinstance(ea_doc.get("ccomp_used"), bool)
            and ea_doc.get("rocq_verified") is True
            and ea_doc.get("axioms") == []
            and len(ea_doc.get("cases", ())) == 10
            and ea_doc.get("raw_entry_exclusion", {}).get("guard_binding") == "STB_GLOBAL"
            and ea_doc.get("raw_entry_exclusion", {}).get("raw_binding") == "STB_LOCAL"
            and ea_doc.get("cold_branch_control", {}).get("scanner_refused") is True
            and ea_doc.get("cold_branch_control", {}).get("sail_passing_trace_matches") is True,
            "packet-entry-audit invariants failed",
        )
        readiness_audits["Q25ap_entry_audit"] = {
            "report": "packet-entry-audit.json",
            "sha256": _sha256(ea_raw),
            "ccomp_used": ea_doc["ccomp_used"],
            "cases": len(ea_doc["cases"]),
            "theorems": len(ea_doc["theorems"]),
            "axioms": ea_doc["axioms"],
            "production_admission": False,
        }
        extra_audit_files.append(("packet-entry-audit.json", ea_raw, "identity"))

    if source_core_res is not None:
        sc_doc, sc_raw = source_core_res
        sc_rocq = cast(Mapping[str, Any], sc_doc.get("rocq", {}))
        sc_neighbor = cast(Mapping[str, Any], sc_doc.get("pure_inline_proof_neighbor", {}))
        _require(
            sc_doc.get("schema") == 1
            and sc_doc.get("item") == "Q25at"
            and sc_doc.get("accepted") is True
            and sc_doc.get("deployed_claims_closed") is False
            and sc_rocq.get("rocq_verified") is True
            and sc_rocq.get("axioms") == []
            and sc_neighbor.get("erased_steps_identical") is True
            and sc_neighbor.get("normalized_c11_identical") is True,
            "packet-source-core invariants failed",
        )
        readiness_audits["Q25at_source_core"] = {
            "report": "packet-source-core.json",
            "sha256": _sha256(sc_raw),
            "core_theorems": len(sc_rocq["core_theorems"]),
            "binding_theorems": len(sc_rocq["binding_theorems"]),
            "axioms": sc_rocq["axioms"],
            "deployed_claims_closed": False,
        }
        source_core = cast(Mapping[str, Any], sc_doc["core"])
        checksum_sites = source_core.get("checksum_sites")
        holdfast_readiness.verify_packet_guard_proof(source_core, sc_rocq, target_revision)
        if "guard_headers" in source_core:
            readiness_audits["Q25at_source_core"]["predicate_syntax_theorems"] = len(sc_rocq["predicate_syntax_theorems"])
            validator = _git(source, "show", f"{target_revision}:examples/first_slice.hf")
            holdfast_readiness.verify_packet_guard_source(source_core, validator)
        if "destination_write_statements" in source_core:
            readiness_audits["Q25at_source_core"]["destination_write_syntax_theorems"] = len(
                sc_rocq["destination_write_syntax_theorems"],
            )
            readiness_audits["Q25at_source_core"]["destination_writes"] = len(source_core["destination_write_statements"])
        if "return_statements" in source_core:
            readiness_audits["Q25at_source_core"]["return_syntax_theorems"] = len(sc_rocq["return_syntax_theorems"])
            readiness_audits["Q25at_source_core"]["returns"] = len(source_core["return_statements"])
        if "helper_bodies" in source_core:
            readiness_audits["Q25at_source_core"]["helper_syntax_theorems"] = len(sc_rocq["helper_syntax_theorems"])
            readiness_audits["Q25at_source_core"]["helper_bodies"] = len(source_core["helper_bodies"])
            readiness_audits["Q25at_source_core"]["helper_calls"] = len(source_core["helper_call_statements"])
        if "validator_body" in source_core:
            readiness_audits["Q25at_source_core"]["validator_body_syntax_theorems"] = len(
                sc_rocq["validator_body_syntax_theorems"],
            )
        if "declaration_headers" in source_core:
            readiness_audits["Q25at_source_core"]["declaration_syntax_theorems"] = len(
                sc_rocq["declaration_syntax_theorems"],
            )
            readiness_audits["Q25at_source_core"]["declarations"] = len(source_core["declaration_headers"])
        if "contract_blocks" in source_core:
            readiness_audits["Q25at_source_core"]["contract_syntax_theorems"] = len(sc_rocq["contract_syntax_theorems"])
            readiness_audits["Q25at_source_core"]["contract_blocks"] = len(source_core["contract_blocks"])
        if "packet_file" in source_core:
            readiness_audits["Q25at_source_core"].update({
                "file_declarations": len(source_core["packet_file"]["declarations"]),
                "package_theorems": len(sc_rocq["package_theorems"]),
                "guard_site_theorems": len(sc_rocq.get("guard_site_theorems", [])),
                "reconstruction_theorems": len(sc_rocq.get("reconstruction_theorems", [])),
                "outcome_theorems": len(sc_rocq["outcome_theorems"]),
            })
        if all(name in classifier["theorems"] for name in holdfast_q25ba.DESTINATION_FRAME_THEOREMS):
            readiness_audits["Q25at_source_core"]["destination_frame_theorems"] = list(
                holdfast_q25ba.DESTINATION_FRAME_THEOREMS,
            )
        checksum_program = _packet_checksum_program(source_core, sc_rocq)
        if effect_syntax or checksum_program is not None:
            _require(checksum_sites is not None, "packet checksum source projection missing")
        if checksum_sites is not None:
            negative_controls = cast(list[Mapping[str, Any]], sc_doc["negative_controls"])
            _require(
                isinstance(checksum_sites, list)
                and len(checksum_sites) == 6
                and len(negative_controls) >= 30
                and all(control["refused"] is True for control in negative_controls),
                "packet checksum source projection controls failed",
            )
            readiness_audits["Q25at_source_core"]["checksum_sites"] = len(checksum_sites)
            readiness_audits["Q25at_source_core"]["source_core_refusals"] = len(negative_controls)
        if checksum_program is not None:
            readiness_audits["Q25at_source_core"]["checksum_program"] = checksum_program
        extra_audit_files.append(("packet-source-core.json", sc_raw, "identity"))

    if f_histories is not None:
        from vos import holdfast_packet_history

        if source_core_res is None:
            raise ValueError("protected histories require the authored packet source proof")
        directory, history_raw, report = f_histories.result()
        logs = {case: (directory / f"{case}.sail.log").read_bytes() for case in holdfast_packet_history.ALL_CASES}
        readiness_audits["protected_history"] = holdfast_packet_history.verify(
            report, handoff, protected, receipt, logs, core=source_core_res[0], directory=directory,
        )
        extra_audit_files.append(("protected-history.json", history_raw, "identity"))
        gzip_members.extend((f"history-{case}.sail.log.gz", gzip.compress(raw, mtime=0), "gzip")
                            for case, raw in logs.items())

    if smt_trial_res is not None:
        st_doc, st_raw = smt_trial_res
        st_rocq = cast(Mapping[str, Any], st_doc.get("rocq_replay", {}))
        _require(
            st_doc.get("schema") == 1
            and st_doc.get("trial") == "Q25fe"
            and st_doc.get("production_admission") is False
            and st_rocq.get("replayed") is True
            and st_rocq.get("search_disabled") is True
            and st_rocq.get("zero_axioms") is True
            and st_rocq.get("reported_axioms") == [],
            "smt-trial invariants failed",
        )
        readiness_audits["Q25fe_smt_trial"] = {
            "report": "smt-trial.json",
            "sha256": _sha256(st_raw),
            "discharged_in_fragment": st_doc["counts"]["discharged_in_fragment"],
            "negative_controls_refused": st_doc["counts"]["negative_controls_refused"],
            "zero_axioms": True,
            "production_admission": False,
        }
        extra_audit_files.append(("smt-trial.json", st_raw, "identity"))

    comparison = {
        "scope": "pinned HoldFast packet-validator and protected-entry development replay",
        "replay_mode": "full",
        "prepared_clight_reports": sorted(prepared_clight or {}),
        "driver_path": "tools/vos/holdfast_pin_replay.py",
        "driver_sha256": _sha256_file(root / "tools/vos/holdfast_pin_replay.py"),
        "producer_revision": target_revision,
        "previous_revision": previous_rev,
        "previous_manifest_sha256": q25ba_entry["sha256"],
        "verifiedos_base_revision": _git(root, "rev-parse", "HEAD").decode("utf-8").strip(),
        "verifiedos_reader_sha256": _sha256_file(root / "tools/vos/holdfast_packet_entry.py"),
        "qualification_sha256": _sha256(receipt_raw),
        "gallina_sha256": receipt["gallina_sha256"],
        "gallina_unchanged": receipt["gallina_sha256"] == previous_receipt["gallina_sha256"],
        "source_closure_count": verified["source_closure_count"],
        "local_producer_count": verified["local_producer_count"],
        "source_proof_audit": verified["packet_replay"]["source_proof_audit"],
        "packet_foundation_inventory": handoff["local_producers"]["Q25ba"]["live_check"],
        "matching_protected_entry_fields": protected_matches,
        "bound_missing_deployed_evidence": receipt["inventory"]["missing_deployed_evidence"],
        "focused_test_cases": focused_cases,
        "focused_test_findings": {},
        "release_closure_cases": release_closure_cases,
        "release_closure_test_log_sha256": _sha256(rel_log.encode("utf-8")),
        "proof_toolchain": probe,
        "matching_assumption_logs": matching_logs,
        "first_slice_proof_exports": receipt["assumption_exports_count"],
        "solver_trusted_axioms": receipt["solver_trusted_axioms"],
        "layout_and_guard_theorems": layout["theorems"],
        "source_classifier": classifier,
        "matched_codegen_sha256": {f: receipt[f] for f in codegen_fields if f not in codegen_changes},
        "matching_generated_parser_sha256": _without(gen_parser, *parser_changes),
        "parser_executable_sha256": {"baseline": old_parser_out["holdfast-parser"], "current": parser_out["holdfast-parser"]},
        "matching_compcert_assembly_sha256": target_cs["asm_sha256"],
        "matching_compcert_clight_sha256": target_cs["clight_sha256"],
        "matching_sail_trace_digest": target_cs["sail_trace_digest"],
        "matching_elf_sha256": elf_digests,
        "matched_base_target_calls": len(calls["first_slice"]),
        "matched_perturbed_target_calls": sum(len(rows) for name, rows in calls.items() if name != "first_slice"),
        "portable_handoff_verification": portable_summary,
        "live_producers": {
            "Q25as": dict(handoff["local_producers"]["Q25as"]["live_check"], report_sha256=_sha256(core_proc.stdout.encode("utf-8"))),
            "Q25at": dict(
                handoff["local_producers"]["Q25at"]["live_check"],
                report_sha256=_sha256(frontend_proc.stdout.encode("utf-8")),
                theorems=frontend["theorems"],
                axioms=frontend["axioms"],
                pending_external_producers=frontend["pending_external_producers"],
            ),
        },
        "artifact_accepted": False,
        "production_admission": False,
        "full_machine_refinement_closed": False,
    }
    if parser_changes:
        comparison["generated_parser_changes"] = parser_changes
    if codegen_changes:
        comparison["codegen_changes"] = codegen_changes
    if assumption_changes:
        comparison["assumption_log_changes"] = assumption_changes
    if python_change:
        comparison["python_change"] = python_change
    if compiler_change:
        comparison["compiler_change"] = compiler_change
    if readiness_audits:
        comparison["readiness_audits"] = readiness_audits

    files_to_write: list[tuple[str, bytes, str]] = [
        ("bindings.json", bindings_raw, "identity"),
        ("comparison.json", _write_json(out_dir / "comparison.json", comparison), "identity"),
        *extra_audit_files,
        ("core.json", core_proc.stdout.encode("utf-8"), "identity"),
        ("focused-tests.txt", ("\n".join(focused_sections)).encode("utf-8"), "identity"),
        ("frontend.json", frontend_proc.stdout.encode("utf-8"), "identity"),
        ("handoff-controls.json", _write_json(out_dir / "handoff-controls.json", controls), "identity"),
        ("handoff-verify.json", verify_raw, "identity"),
        ("protected-entry-replay.json", _write_json(out_dir / "protected-entry-replay.json", independent_protected), "identity"),
        ("protected-entry-report.json", protected_raw, "identity"),
        *((name, raw, "identity") for name, raw in compiler_logs.items()),
        ("release-closure-focused.txt", rel_log.encode("utf-8"), "identity"),
        *gzip_members,
        ("qualification.json.gz", gzip.compress(receipt_raw, mtime=0), "gzip"),
        ("verifiedos-handoff.json.gz", gzip.compress(handoff_raw, mtime=0), "gzip"),
    ]
    for log_name in (
        "FirstSlice.assumptions.log",
        "FirstSlice.kernel.log",
        "PacketSpanLayout.assumptions.log",
        "PacketSpanLayout.compile.log",
        "PacketSpanLayout.kernel.log",
        "PacketSourceCorrespondence.assumptions.log",
        "PacketSourceCorrespondence.compile.log",
        "PacketSourceCorrespondence.kernel.log",
    ):
        raw_log = (receipt_dir / log_name).read_bytes()
        _require(_sha256(raw_log) == receipt["artifacts_sha256"][str(receipt_dir / log_name)], f"log hash mismatch: {log_name}")
        files_to_write.append((f"{log_name}.gz", gzip.compress(raw_log, mtime=0), "gzip"))

    members: list[retained_evidence.Member] = []
    for member_name, data, encoding in files_to_write:
        dest = out_dir / member_name
        dest.write_bytes(data)
        members.append(retained_evidence.Member(dest, member_name, encoding))
    return comparison, members


def _footprint_observe(elf: Path, log: Path, symbols: Mapping[str, Any]) -> dict[str, Any]:
    text = copy_envelope.read_elf(elf.read_bytes())
    start = int(symbols["q25bb_arena"][1])
    entries = {int(symbols[name][1]): name for _, name, _ in holdfast_footprint.OPERATIONS}
    records = trace.iter_commit(log.read_text(encoding="utf-8").splitlines())
    active: dict[str, Any] | None = None
    return_pc: int | None = None
    previous_pc: int | None = None
    previous_word: int | None = None
    observations: list[dict[str, Any]] = []
    retired = 0
    terminal: list[tuple[str, int, int, int]] = []
    htif = int(symbols["tohost"][1])
    for record in records:
        kind, *parts = record.split()
        if kind == "I":
            pc, word = (int(part, 16) for part in parts)
            offset = pc - text.text_base
            _require(0 <= offset <= len(text.text) - 4 and offset % 4 == 0, "PC outside .text")
            _require(int.from_bytes(text.text[offset:offset + 4], "little") == word, "trace word mismatch")
            _require(bool(retired) or pc == text.entry, "unexpected first instruction PC")
            retired += 1
            if pc == return_pc:
                _require(
                    previous_word is not None and copy_envelope._is_return_insn(previous_word),
                    "return PC reached without return instruction",
                )
                _require(active is not None, "missing active operation")
                observations.append(cast(dict[str, Any], active))
                active, return_pc = None, None
            if pc in entries:
                _require(active is None and previous_pc is not None, "nested or missing caller PC")
                _require(
                    previous_word is not None and copy_envelope._is_call_insn(previous_word),
                    "entry reached without call instruction",
                )
                active = {"entry": entries[pc], "caller_arena_accesses": [], "retired": 0}
                return_pc = cast(int, previous_pc) + 4
            if active is not None:
                active["retired"] += 1
            previous_pc, previous_word = pc, word
        elif kind in ("W", "R"):
            address, width, tag, value = int(parts[0], 16), int(parts[1]), int(parts[2]), int(parts[3], 16)
            if active is not None and address < start + 16 and address + width > start:
                active["caller_arena_accesses"].append([kind, address - start, width])
            if address == htif:
                terminal.append((kind, width, tag, value))
        else:
            _require(kind != "T", f"unexpected trap in footprint replay: {record}")
    _require(active is None and terminal == [("W", 8, 0, 1)], f"unexpected terminal HTIF: {terminal}")
    _require(len(observations) == len(holdfast_footprint.OPERATIONS), "operation count mismatch")
    differences: list[str] = []
    for observation, (label, entry, accesses) in zip(observations, holdfast_footprint.OPERATIONS, strict=True):
        _require(observation["entry"] == entry, f"entry mismatch for {label}")
        observation["case"] = label
        if observation["caller_arena_accesses"] != accesses:
            differences.append(label)
    return {"operations": observations, "retired": retired, "caller_footprint_differences": differences}


_ADAPTER_PROBE: Final = """
import json, runpy, subprocess, sys
from hashlib import sha256
from pathlib import Path
from toolchain import copy_service_trial, elaborate, parser, sync_lowering
source, prior_pin, scratch = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
example = copy_service_trial.COPY_SERVICE_EXAMPLE
data = (source / example).read_bytes()
with parser.cached_build(source) as pbin:
    parsed = parser.parse_source(pbin, data, surface=True)
lowered = sync_lowering.lower_module(data, parsed, checked=elaborate.elaborate(data, parsed))
adapter = copy_service_trial._render_vos_copy_service_header(lowered.c_source)
prior_py = scratch / "prior_copy_service_trial.py"
prior_py.write_bytes(subprocess.check_output(["git", "-C", str(source), "show", f"{prior_pin}:tools/toolchain/copy_service_trial.py"], timeout=30))
prior = runpy.run_path(str(prior_py))["_render_vos_copy_service_header"](lowered.c_source)
if adapter == prior:
    raise ValueError("the previous adapter matches the current adapter")
print(json.dumps({
    "example_sha256": sha256(data).hexdigest(),
    "producer_sha256": sha256((source / "tools/toolchain/copy_service_trial.py").read_bytes()).hexdigest(),
    "prior_producer_sha256": sha256(prior_py.read_bytes()).hexdigest(),
    "lowered_c_sha256": sha256(lowered.c_source.encode("utf-8")).hexdigest(),
    "adapter": adapter,
    "prior_adapter": prior,
}))
"""


def _replay_adapter_footprint(
    root: Path,
    source: Path,
    revision: str,
    compiler: Path,
    simulator: Path,
    out_dir: Path,
    env: Mapping[str, str],
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    probe = _run_holdfast_probe(
        source,
        _ADAPTER_PROBE,
        [str(source), holdfast_footprint.PRIOR_ADAPTER_PIN, str(out_dir)],
        env=env,
    )
    wrapper = copy_q25bb_client.entry_wrapper(16).replace(
        "    call vos_copy_target_layout\n    li x5, 1\n    bne x10, x5, q25bb_layout_fail\n",
        "",
    ).replace("call holdfast_copy_trial", "call copy_footprint")
    c_path = out_dir / "footprint.c"
    c_path.write_text(holdfast_footprint.HARNESS, encoding="utf-8")
    profile = root / "model/config/verifiedos.json"
    conf = compiler.with_name("compcert.ini")
    adapter = str(probe["adapter"])
    prior = str(probe["prior_adapter"])
    definitions = (
        ("baseline", adapter, []),
        ("previous-adapter", prior, [name for name, _, _ in holdfast_footprint.OPERATIONS]),
        ("read-source-extent", adapter.replace("i < length; ++i", "i < extent; ++i", 1), ["accepted-submit"]),
    )

    def _run_variant(item: tuple[str, str, list[str]]) -> tuple[str, dict[str, Any]]:
        name, body, expected_diffs = item
        _require(name == "baseline" or body != adapter, f"control {name} did not alter adapter")
        variant_dir = out_dir / name
        variant_dir.mkdir(parents=True, exist_ok=True)
        (variant_dir / "footprint.c").write_text(holdfast_footprint.HARNESS, encoding="utf-8")
        header = variant_dir / "adapter.h"
        header.write_text(body, encoding="utf-8")
        assembly, elf = variant_dir / f"{name}.s", variant_dir / f"{name}.elf"
        subprocess.run(
            [
                str(compiler), "-conf", str(conf), "-S", "-fverifiedos-typed", "-O0",
                "-Wp,-ffreestanding", "footprint.c", "-o", str(assembly),
            ],
            cwd=variant_dir, check=True, timeout=180,
        )
        normalized = compiler_diff.normalize(assembly.read_text(encoding="utf-8"))
        stream = normalized + wrapper
        refusals = compiler_diff.refusals(stream)
        _require(not refusals, f"{name} assembly refusals: {refusals[:12]}")
        assembler = asm.Assembler(compiler_diff.compose(stream), name, data_base=copy_q25bb_client.DATA_BASE)
        sections, symbols, entry = assembler.assemble()
        image.write_elf(elf, sections, symbols, entry)
        sim = copy_target.execute(simulator, profile, elf, timeout=60)
        _require((sim["verdict"], sim["code"]) == ("pass", 0), f"footprint run failed: {sim}")
        log = Path(str(sim["log"]))
        obs = _footprint_observe(elf, log, symbols)
        _require(obs["caller_footprint_differences"] == expected_diffs, f"{name} diffs mismatch: {obs}")
        obs.update({
            "elf_sha256": _sha256_file(elf),
            "assembly_sha256": _sha256_file(assembly),
            "raw_trace_sha256": _sha256_file(log),
            "normalized_trace_sha256": sim["trace_sha256"],
            "adapter_sha256": _sha256_file(header),
            "htif_code": sim["code"],
            "text_bytes": sum(len(sec.data) for sec in sections if sec.name == ".text"),
        })
        return name, obs

    with ThreadPoolExecutor(max_workers=len(definitions)) as pool:
        observations = dict(pool.map(_run_variant, definitions))
    report = {
        "schema": "verifiedos-holdfast-copy-adapter-footprint/1",
        "holdfast_revision": revision,
        "previous_holdfast_revision": holdfast_footprint.PRIOR_ADAPTER_PIN,
        "previous_adapter_producer_sha256": probe["prior_producer_sha256"],
        "holdfast_example_sha256": probe["example_sha256"],
        "holdfast_adapter_producer_sha256": probe["producer_sha256"],
        "lowered_c_sha256": probe["lowered_c_sha256"],
        "compiler_sha256": _sha256_file(compiler),
        "compiler_config_sha256": _sha256_file(conf),
        "simulator_sha256": _sha256_file(simulator),
        "profile_sha256": _sha256_file(profile),
        "harness_sha256": _sha256_file(c_path),
        "observations": observations,
        **copy_q25bb_client.NON_ACCEPTANCE_FLAGS,
    }
    _write_json(out_dir / "report.json", report)
    return report


def _replay_provider_locks(source: Path, revision: str, work: Path, env: Mapping[str, str]) -> dict[str, str]:
    original = _git(source, "show", f"{revision}:examples/copy_service.hf")
    old_layout = b"u32 Generation,\n    u32 Produced,\n    u32 Consumed);"
    new_layout = b"u32 Consumed,\n    u32 Produced,\n    u32 Generation);"
    _require(original.count(old_layout) == 1, "provider layout marker not unique")
    reordered = original.replace(old_layout, new_layout)
    workspace = work / "provider-workspace"

    def _lock_variant(item: tuple[str, bytes]) -> None:
        variant, provider = item
        pkg = workspace / "copy-service" / variant
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "holdfast-package.toml").write_text(
            'name = "copy-service"\n'
            f'revision = "{variant}"\n'
            'edition = "math-2"\n'
            'target = "rocq-gallina"\n'
            'inputs = ["target.cfg"]\n'
            '[modules]\n'
            '"Examples.CopyService" = "CopyService.hf"\n'
            '[dependencies]\n',
            encoding="utf-8",
        )
        (pkg / "target.cfg").write_bytes(b"q25bb-copy-service-trial")
        (pkg / "CopyService.hf").write_bytes(provider)
        lock = work / f"{variant}.lock"
        var_env = dict(env)
        var_env["PYTHONPYCACHEPREFIX"] = str(work / "pycache" / f"lock-{variant}")
        proc = _run_holdfast_cli(
            source,
            ["holdfast-parser", "lock-package", str(workspace), "copy-service", variant, "--output", str(lock)],
            env=var_env,
            timeout=180,
        )
        _require(proc.returncode == 0, f"lock-package {variant} failed:\n{proc.stdout}\n{proc.stderr}")

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(_lock_variant, (("original", original), ("reordered", reordered))))

    orig_src = workspace / "copy-service/original/CopyService.hf"
    try:
        orig_src.write_bytes(reordered)
        refusal = _run_holdfast_cli(
            source,
            ["holdfast-parser", "build-package", str(workspace), str(work / "original.lock")],
            env=env,
            timeout=180,
        )
        expected = "stale package lock: inputs for copy-service@original changed"
        _require(refusal.returncode != 0 and expected in refusal.stderr, f"stale lock not refused: {refusal.stderr}")
        (work / "stale-provider-lock.log").write_text(refusal.stderr, encoding="utf-8")
    finally:
        orig_src.write_bytes(original)
    return {
        "original": _sha256_file(work / "original.lock"),
        "reordered": _sha256_file(work / "reordered.lock"),
    }


def _policy_slice(repo: Path, revision: str) -> bytes:
    raw = _git(repo, "show", f"{revision}:docs/assurance/workflow-contract.md")
    marker = b"## Accounting and decision thresholds\n"
    _, heading, rest = raw.partition(marker)
    _require(bool(heading), f"{revision} lacks accounting and decision thresholds section")
    return heading + rest.split(b"\n## ", 1)[0]


def _policy_sha(comparison: Mapping[str, Any]) -> str:
    if "accounting_threshold_section_changes" in comparison:
        _require(comparison["accounting_threshold_section_changes"] == holdfast_copy.ACCOUNTING_TEXT
                 and "unchanged_accounting_threshold_section_sha256" not in comparison,
                 "unreviewed accounting text changes")
        return holdfast_copy.ACCOUNTING_TEXT["current_sha256"]
    digest = comparison.get("unchanged_accounting_threshold_section_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid accounting text digest")
    return digest


def _q25bb_reuse_check(
    root: Path,
    source: Path,
    pin_doc: Mapping[str, Any],
    target_revision: str,
    compiler: Path,
    simulator: Path,
    *,
    fresh: bool,
) -> dict[str, Any] | None:
    if fresh:
        return None
    evidence = root / holdfast_pin.EVIDENCE_REL
    baseline_rev, baseline_manifest_path, baseline_manifest, baseline_rel, baseline_sha, baseline_comp = (
        _resolve_baseline_bundle(evidence, pin_doc, "q25bb")
    )
    if not _git_is_ancestor(source, baseline_rev, target_revision):
        return None
    changed = _git_changed_files(source, baseline_rev, target_revision)
    if not q25bb_reuse_eligible(changed):
        return None
    for flag, expected in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
        if baseline_comp.get(flag) is not expected:
            return None

    baseline_dir = baseline_manifest_path.parent
    if "report.json" not in baseline_manifest["files"]:
        return None
    baseline_report = _bundle_member_json(baseline_dir, baseline_manifest, "report.json")
    for flag, expected in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
        if baseline_report.get(flag) is not expected:
            return None

    policy_sha = _sha256(_policy_slice(source, target_revision))
    if policy_sha != _policy_sha(baseline_comp):
        return None

    conf = compiler.with_name("compcert.ini")
    profile = root / "model/config/verifiedos.json"
    tool_checks = {
        "compiler": (_sha256_file(compiler), baseline_report.get("compiler_sha256")),
        "compcert_ini": (_sha256_file(conf), baseline_report.get("compcert_ini_sha256")),
        "simulator": (_sha256_file(simulator), baseline_report.get("simulator_sha256")),
        "profile": (_sha256_file(profile), baseline_report.get("profile_sha256")),
    }
    if any(actual != expected for actual, expected in tool_checks.values()):
        return None

    closure = {path: _sha256(_git(source, "show", f"{target_revision}:{path}")) for path in _Q25BB_CLIENT_CLOSURE}
    prior_closure = {
        **cast(Mapping[str, str], baseline_comp["unchanged_holdfast_client_closure_sha256"]),
        **{
            p: c["current_sha256"]
            for p, c in cast(Mapping[str, Mapping[str, str]], baseline_comp.get("holdfast_client_closure_changes", {})).items()
        },
    }
    if closure != prior_closure:
        return None

    with tempfile.TemporaryDirectory(prefix="vos-q25bb-prep-check-") as td:
        prep_record = copy_package.prepare(root, Path(td) / "prepared")
    if prep_record.get("outputs") != copy_q25bb_client.FROZEN_PREPARED_OUTPUTS:
        return None

    baseline_oids = _git_oids(source, baseline_rev, _Q25BB_FROZEN_GIT_PATHS)
    git_oids = _git_oids(source, target_revision, _Q25BB_FROZEN_GIT_PATHS)
    if baseline_oids != git_oids:
        return None

    return {
        "baseline_rev": baseline_rev,
        "baseline_rel": baseline_rel,
        "baseline_sha": baseline_sha,
        "baseline_comp": baseline_comp,
        "closure": closure,
        "policy_sha": policy_sha,
        "verified_unchanged_inputs": {
            "changed_files_since_baseline": changed,
            "holdfast_git_oids": git_oids,
            "policy_slice_sha256": policy_sha,
            "verifiedos_tools_sha256": {name: actual for name, (actual, _) in tool_checks.items()},
            "prepared_outputs_matched": len(copy_q25bb_client.FROZEN_PREPARED_OUTPUTS),
        },
    }


def replay_q25bb(
    root: Path,
    source: Path,
    build_root: Path,
    pin_doc: Mapping[str, Any],
    target_revision: str,
    lane: Path,
    compiler: Path,
    simulator: Path,
    cc: str,
    *,
    allow_gallina_change: bool = False,
    fresh: bool = False,
    reuse_ctx: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], list[retained_evidence.Member]]:
    """Run HoldFast Q25bb copy-service trial, purecap footprint, and provider-lock replay."""
    evidence = root / holdfast_pin.EVIDENCE_REL
    q25bb_entry = cast(Mapping[str, str], pin_doc["replays"]["q25bb"])
    prev_entry_path = evidence / q25bb_entry["path"]
    previous_rev = str(pin_doc["revision"])

    q_lane = lane / "q25bb"
    work = q_lane / "work"
    target_dir = work / "target"
    footprint_dir = q_lane / "footprint"
    work.mkdir(parents=True, exist_ok=True)

    def _run_vos_tests() -> Path:
        vos_env = _holdfast_env(q_lane / "vos", include_vos_vars=False)
        mods = ("test_copy_q25bb_client", "test_copy_envelope")

        def _run_one_vos(mod: str) -> str:
            mod_env = dict(vos_env)
            mod_env["PYTHONPYCACHEPREFIX"] = str(q_lane / "vos" / "pycache" / mod)
            proc = subprocess.run(
                [sys.executable, "-B", "tools/run.py", "test", "--only", mod],
                cwd=root, env=mod_env, capture_output=True, text=True, timeout=300, check=False,
            )
            combined = proc.stdout + proc.stderr
            _require(proc.returncode == 0, f"FreeHold {mod} failed:\n{combined}")
            return combined

        with ThreadPoolExecutor(max_workers=len(mods)) as pool:
            guest_focused_logs = list(pool.map(_run_one_vos, mods))
        log_path = work / "guest-focused-tests.log"
        log_path.write_text("".join(guest_focused_logs), encoding="utf-8")
        return log_path

    if reuse_ctx is None and not fresh:
        reuse_ctx = _q25bb_reuse_check(
            root, source, pin_doc, target_revision, compiler, simulator, fresh=fresh,
        )

    if reuse_ctx is not None:
        baseline_rev = str(reuse_ctx["baseline_rev"])
        baseline_rel = str(reuse_ctx["baseline_rel"])
        baseline_sha = str(reuse_ctx["baseline_sha"])
        baseline_comp = cast(Mapping[str, Any], reuse_ctx["baseline_comp"])
        _log(f"q25bb: inputs unchanged since {baseline_rev[:7]}; reusing verified baseline + running FreeHold tests")
        guest_log_path = _run_vos_tests()
        comparison: dict[str, Any] = {
            "schema": baseline_comp["schema"],
            "replay_mode": "reused",
            "reused_from": {
                "revision": baseline_rev,
                "path": baseline_rel,
                "sha256": baseline_sha,
            },
            "verified_unchanged_inputs": reuse_ctx["verified_unchanged_inputs"],
            "driver_path": "tools/vos/holdfast_pin_replay.py",
            "driver_sha256": _sha256_file(root / "tools/vos/holdfast_pin_replay.py"),
            "holdfast_revision": target_revision,
            "previous_holdfast_revision": previous_rev,
            "previous_manifest": {"path": str(prev_entry_path.relative_to(root).as_posix()), "sha256": q25bb_entry["sha256"]},
            "verifiedos_validation_revision": _git(root, "rev-parse", "HEAD").decode("utf-8").strip(),
            "holdfast_toolchain_tree": _git(source, "rev-parse", f"{target_revision}:tools/toolchain").decode("utf-8").strip(),
            "unchanged_holdfast_client_closure_sha256": reuse_ctx["closure"],
            "unchanged_accounting_threshold_section_sha256": reuse_ctx["policy_sha"],
            "frozen_source_revision": copy_q25bb_client.FROZEN_SOURCE_REVISION,
            "prepared_outputs_matched": baseline_comp["prepared_outputs_matched"],
            "standalone_c17_syntax_exit": baseline_comp["standalone_c17_syntax_exit"],
            "matching_target_elfs_and_normalized_traces": baseline_comp["matching_target_elfs_and_normalized_traces"],
            "matching_native_exit_comparisons": baseline_comp["matching_native_exit_comparisons"],
            "stale_pin_refusal": baseline_comp["stale_pin_refusal"],
            "fixed_development_join": baseline_comp["fixed_development_join"],
            "holdfast_local_qualification": baseline_comp["holdfast_local_qualification"],
            "holdfast_package_cases": baseline_comp["holdfast_package_cases"],
            "holdfast_retained_native_caller": baseline_comp["holdfast_retained_native_caller"],
            **copy_q25bb_client.NON_ACCEPTANCE_FLAGS,
        }
        comp_path = work / "comparison.json"
        _write_json(comp_path, comparison)
        return comparison, [
            retained_evidence.Member(comp_path, "comparison.json"),
            retained_evidence.Member(guest_log_path, "guest-focused-tests.log"),
        ]

    _log("q25bb: running FreeHold tests, copy client, HoldFast qualification, and footprint/locks in parallel")

    def _run_target_and_syntax() -> None:
        copy_q25bb_client.run(
            root, source, compiler, simulator, target_dir, cc=cc, expected_revision=target_revision,
        )
        syntax = copy_package.check_syntax(root, target_dir / "prepared", work / "syntax")
        _write_json(work / "syntax.json", syntax)

    def _run_hf_cli_step(sub_args: list[str], out_name: str, key: str) -> None:
        step_env = _holdfast_env(q_lane / "hf" / key, build_root=build_root, include_vos_vars=True)
        proc = _run_holdfast_cli(source, sub_args, env=step_env, timeout=600)
        _require(proc.returncode == 0, f"{sub_args} failed:\n{proc.stdout}\n{proc.stderr}")
        (work / out_name).write_text(proc.stdout, encoding="utf-8")

    def _run_hf_pkg_tests() -> None:
        test_env = _holdfast_env(q_lane / "hf" / "pkg-test", build_root=build_root, include_vos_vars=True)
        pkg_test = _run_holdfast_cli(
            source, ["test", "--jobs", "6", "--only", "test_holdfast_copy_service_trial"], env=test_env, timeout=600,
        )
        pkg_test_log = pkg_test.stdout + pkg_test.stderr
        _require(
            pkg_test.returncode == 0 and "the tools behave as their tests hold them to." in pkg_test_log,
            f"test_holdfast_copy_service_trial failed:\n{pkg_test_log}",
        )
        (work / "guest-package-tests.log").write_text(pkg_test_log, encoding="utf-8")

    def _run_footprint() -> None:
        fp_env = _holdfast_env(q_lane / "fp", build_root=build_root, include_vos_vars=True)
        _replay_adapter_footprint(root, source, target_revision, compiler, simulator, footprint_dir, fp_env)

    def _run_locks() -> dict[str, str]:
        lk_env = _holdfast_env(q_lane / "lk", build_root=build_root, include_vos_vars=True)
        return _replay_provider_locks(source, target_revision, work, lk_env)

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_vos = pool.submit(_run_vos_tests)
        f_client = pool.submit(_run_target_and_syntax)
        f_qual = pool.submit(
            _run_hf_cli_step,
            ["holdfast-parser", "qualify-copy-service", "--ccomp", str(compiler)],
            "holdfast-qualification.json",
            "qualify",
        )
        f_caller = pool.submit(
            _run_hf_cli_step,
            ["holdfast-parser", "qualify-retained-native-caller"],
            "retained-native-caller.json",
            "caller",
        )
        f_cases = pool.submit(
            _run_hf_cli_step,
            ["holdfast-parser", "test-package", "examples/copy_service.cases.toml"],
            "package-cases.json",
            "cases",
        )
        f_fp = pool.submit(_run_footprint)
        f_locks = pool.submit(_run_locks)

        # The package tests share the qualification's proof cache and compiler.
        f_qual.result()
        f_pkg_test = pool.submit(_run_hf_pkg_tests)
        f_vos.result()
        f_client.result()
        f_caller.result()
        f_cases.result()
        f_pkg_test.result()
        f_fp.result()
        f_locks.result()

    return _verify_q25bb_replay(root, source, pin_doc, target_revision, q_lane, compiler,
                                allow_gallina_change=allow_gallina_change)


def _read_copy_report(path: Path) -> tuple[dict[str, Any], bytes]:
    """Apply the offline reader's key checks to the exact bytes hashed at staging."""
    raw = path.read_bytes()
    return holdfast_readiness._json_object(path, raw, None), raw


def _verify_q25bb_replay(
    root: Path, source: Path, pin_doc: Mapping[str, Any], target_revision: str, q_lane: Path,
    compiler: Path, *, allow_gallina_change: bool = False,
) -> tuple[dict[str, Any], list[retained_evidence.Member]]:
    """Compare the completed native copy reports and stage the verified members."""
    evidence = root / holdfast_pin.EVIDENCE_REL
    q25bb_entry = pin_doc["replays"]["q25bb"]
    previous_rev = pin_doc["revision"]
    prev_entry_path = evidence / q25bb_entry["path"]
    baseline_rev, prev_manifest_path, prev_manifest, _, _, previous_comp = _resolve_baseline_bundle(
        evidence, pin_doc, "q25bb",
    )
    prev_dir = prev_manifest_path.parent
    placement_dir = evidence / _Q25BB_PLACEMENT_BUNDLE
    placement_manifest = _load_bound_json(placement_dir / "manifest.json", _Q25BB_PLACEMENT_MANIFEST_SHA)
    work = q_lane / "work"
    target_dir = work / "target"
    footprint_dir = q_lane / "footprint"
    footprint, footprint_raw = _read_copy_report(footprint_dir / "report.json")
    holdfast_footprint.verify_observations(footprint)
    recorded = target_dir / "prepared" / copy_package.RECORD
    record = holdfast_readiness._load_json_object(recorded)
    old_record = _bundle_member_json(prev_dir, prev_manifest, "source-record.json")
    _require(_without(record, "sources") == _without(old_record, "sources"), "prepared record metadata drifted")
    _require(record["outputs"] == copy_q25bb_client.FROZEN_PREPARED_OUTPUTS, "prepared outputs drifted")
    syntax = holdfast_readiness._load_json_object(work / "syntax.json")

    # Validate client closure & accounting policy thresholds.
    closure = {path: _sha256(_git(source, "show", f"{target_revision}:{path}")) for path in _Q25BB_CLIENT_CLOSURE}
    prior_closure = {
        **previous_comp["unchanged_holdfast_client_closure_sha256"],
        **{p: c["current_sha256"] for p, c in previous_comp.get("holdfast_client_closure_changes", {}).items()},
    }
    closure_changes = _check_q25bb_client_closure(baseline_rev, target_revision, prior_closure, closure)
    postconditions = (baseline_rev, target_revision) == holdfast_copy.POSTCONDITION_REVISIONS
    policy = _sha256(_policy_slice(source, target_revision))
    if postconditions:
        transition = {"previous_sha256": _policy_sha(previous_comp), "current_sha256": policy}
        _require(transition == holdfast_copy.ACCOUNTING_TEXT, "accounting thresholds drifted")
        policy_fields: dict[str, Any] = {"accounting_threshold_section_changes": transition}
    else:
        _require(policy == _policy_sha(previous_comp), "accounting thresholds drifted")
        policy_fields = {"unchanged_accounting_threshold_section_sha256": policy}

    prior_report, prior_env, prior_ctrls = copy_q25bb_client.validate_bundle_dir(prev_dir, expected_revision=baseline_rev)
    report, envelope, controls = copy_q25bb_client.validate_bundle_dir(target_dir, expected_revision=target_revision)
    norm_report = (
        "holdfast_revision", "raw_log_sha256", "prepared_source_sha256",
        "envelope_sha256", "controls_sha256", "native_parity_sha256",
    )
    compiler_change = _compare_compiler(prior_report["compiler_sha256"], report["compiler_sha256"])
    if compiler_change:
        norm_report += ("compiler_sha256", "qualified_target_entry_producer_refusal", "compiler_provenance")
    _require(_without(report, *norm_report) == _without(prior_report, *norm_report), "target report drifted")
    _require(_without(envelope, "raw_log_sha256", "prepared_source_sha256") == _without(prior_env, "raw_log_sha256", "prepared_source_sha256"), "envelope drifted")
    current_cases = cast(Mapping[str, Any], controls["controls"])
    _require(_without(controls, "controls") == _without(prior_ctrls, "controls"), "controls header drifted")
    for cname, cval in current_cases.items():
        _require(_without(cval, "raw_log_sha256") == _without(prior_ctrls["controls"][cname], "raw_log_sha256"), f"control {cname} drifted")

    parity = holdfast_readiness._load_json_object(target_dir / "native-parity.json")
    prior_parity = _bundle_member_json(prev_dir, prev_manifest, "native-parity.json")
    if _Q25BB_COPY_TRIAL in closure_changes:
        prior_native_report = prior_parity["native_report"]
        _require(prior_native_report["schema"] == "holdfast-copy-trial-native/1", "unexpected native baseline")
        prior_parity = prior_parity | {"native_report": _without(prior_native_report, "verifiedos_revision") | {
            "schema": "holdfast-copy-trial-native/2",
            "freehold_revision": prior_native_report["verifiedos_revision"],
        }}
    _require(_without(parity, "holdfast_revision") == _without(prior_parity, "holdfast_revision"), "native parity drifted")
    stale_refusal = _run_control(
        lambda: copy_q25bb_client.validate_bundle_dir(target_dir, expected_revision=previous_rev),
        "report: HoldFast revision differs from requested pin",
    )["diagnostic"]

    _require(syntax["returncode"] == 0 and syntax["source_record_sha256"] == report["prepared_source_sha256"], "C17 syntax check failed")

    # Fixed placement check against 74753bf baseline.
    fixed_prior = _bundle_member_json(placement_dir, placement_manifest, "fixed-development-join.json")
    elf_bytes = (target_dir / "q25bb-client.elf").read_bytes()
    _require(_sha256(elf_bytes) == report["elf_sha256"] == fixed_prior["candidate_elf_sha256"], "fixed ELF mismatch")
    base = int(envelope["static_footprint"]["members"]["compiled C"]["start"], 16)
    size = int(envelope["static_footprint"]["service_text_bytes"])
    loaded = copy_envelope.read_elf(elf_bytes)
    start_off = base - loaded.text_base
    code = loaded.text[start_off:start_off + size]
    entries = {name: int(entry["entry_pc"], 16) - base for name, entry in envelope["operations"].items()}
    _require(
        len(code) == size == fixed_prior["copy_bytes"]
        and _sha256(code) == fixed_prior["copy_rx_sha256"]
        and entries == fixed_prior["public_abi_offsets"],
        "fixed placement join mismatch",
    )

    # Validate local HoldFast qualification, package cases, and retained native caller.
    qual, qual_raw = _read_copy_report(work / "holdfast-qualification.json")
    prior_qual = _bundle_member_json(prev_dir, prev_manifest, "holdfast-qualification.json")
    reviewed_copy_change = postconditions or (baseline_rev, target_revision) in (_EFFECT_SYNTAX_REVISIONS, _FREEHOLD_REVISIONS)
    source_example, prior_source_example = qual["source_example"], prior_qual["source_example"]
    reviewed_copy_digests = {}
    if postconditions:
        original = {
            "source_sha256": holdfast_handoff_census.HANDOFF_SOURCES["examples/copy_service.hf"],
            "gallina_sha256": holdfast_handoff_census.COPY_GALLINA_TRANSITION[1],
        }
        expected = {
            "source_sha256": holdfast_handoff_census.SCHEDULE_SOURCES["examples/copy_service.hf"],
            "gallina_sha256": holdfast_handoff_census.COPY_POSTCONDITIONS_GALLINA,
        }
        _require(all(prior_source_example[key] == old and source_example[key] == expected[key]
                     for key, old in original.items()), "copy-service postcondition inputs drifted")
        reviewed_copy_digests = {
            f"copy_service.{key}": {"previous_sha256": old, "current_sha256": expected[key]}
            for key, old in original.items()
        }
    elif reviewed_copy_change:
        reviewed_copy_digests = _check_effect_syntax_digests(
            baseline_rev,
            target_revision,
            {f"copy_service.{key}": prior_source_example[key] for key in ("source_sha256", "gallina_sha256")},
            {f"copy_service.{key}": source_example[key] for key in ("source_sha256", "gallina_sha256")},
        )
    laws_sha = _sha256(_git(source, "show", f"{target_revision}:tools/rocq/copy_service_laws.v"))
    _check_copy_live_id_laws(baseline_rev, target_revision, prior_qual, qual, laws_sha)
    adapter_changes = _check_q25bb_adapter_outputs(baseline_rev, target_revision, prior_qual, qual)
    _require(
        qual["item"] == "Q25bb" and qual["accepted"] is True
        and qual["rocq_laws_verified"] is True and qual["rocq_laws_axioms"] == []
        and (reviewed_copy_change or allow_gallina_change or source_example["gallina_sha256"] == prior_source_example["gallina_sha256"]),
        "Q25bb local qualification invariants failed",
    )
    if adapter_changes:
        _require(footprint["lowered_c_sha256"] == source_example["lowered_receipt"]["lowered_c_sha256"]
                 and footprint["observations"]["baseline"]["adapter_sha256"] == qual["frozen_c_client"]["adapter_sha256"],
                 "Q25bb target footprint does not bind the reviewed adapted output")

    pkg_cases, pkg_cases_raw = _read_copy_report(work / "package-cases.json")
    prior_pkg_cases = _bundle_member_json(prev_dir, prev_manifest, "package-cases.json")
    native_observations = pkg_cases["cases"][0]["observations"]
    prior_native = prior_pkg_cases["cases"][0]["observations"]
    native_compiler = native_observations["compcert_sail"]
    prior_native_compiler = prior_native["compcert_sail"]
    if native_compiler.get("available") is True:
        _require(native_compiler.get("ccomp") == str(compiler.resolve())
                 and native_compiler.get("exit_code") == 0,
                 "package case did not compile with the replay compiler")
        native_compiler = _without(native_compiler, "ccomp")
        prior_native_compiler = _without(prior_native_compiler, "ccomp")
        if compiler_change and prior_native_compiler.get("available") is False:
            _require(
                native_compiler == {
                    "available": True,
                    "exit_code": 0,
                    "assembly_line_count": 10,
                    "assembly_sha256": "bfb2c2dc8660eefcab8a1f4c40b4d0314cfb18c365e265c3ad93cd52820b5dab",
                    "output": "",
                },
                "new Q39 package case assembly differs from the reviewed output",
            )
            prior_native_compiler = native_compiler
    pkg_case_match = (
        _without(pkg_cases["cases"][1], "gallina_sha256") == _without(prior_pkg_cases["cases"][1], "gallina_sha256")
        if allow_gallina_change
        else pkg_cases["cases"][1] == prior_pkg_cases["cases"][1]
    )
    scheduled = holdfast_handoff_census.requires_packet_schedule(target_revision)
    claims = holdfast_copy.POSTCONDITION_CLAIMS if scheduled else 111
    if reviewed_copy_change:
        expected_case = prior_pkg_cases["cases"][1] | {
            "source_sha256": source_example["source_sha256"],
            "gallina_sha256": {"PackageCaseSource.v": source_example["gallina_sha256"]},
            "checked_claims": claims,
        }
        pkg_case_match = pkg_cases["cases"][1] == expected_case
    package_summary = {
        "receipt_sha256": _sha256(pkg_cases_raw),
        "checked_claims": pkg_cases["cases"][1]["checked_claims"],
        "kernel_assumptions": pkg_cases["cases"][1]["kernel_assumptions"],
    }
    if scheduled:
        package_summary["required_observations"] = list(holdfast_copy.NATIVE_OBSERVATIONS)
        if postconditions:
            prior_native = prior_native | {"optimizations": holdfast_copy.native_results()}
        paths = ("examples/copy_service.hf", "examples/copy_service.cases.toml",
                 "examples/copy_service_cases/observations.c", "examples/copy_service_cases/overlapping.hf")
        holdfast_copy.check_packages(
            pkg_cases, qual, {"holdfast_revision": target_revision, "holdfast_package_cases": package_summary},
            {path: _sha256(_git(source, "show", f"{target_revision}:{path}")) for path in paths}, _sha256(pkg_cases_raw),
        )
    _require(
        pkg_case_match
        and _without(native_observations, "compcert_sail") == _without(prior_native, "compcert_sail")
        and native_compiler == prior_native_compiler
        and pkg_cases["cases"][1]["checked_claims"] == claims
        and pkg_cases["cases"][1]["kernel_assumptions"] == [],
        "Q25bb package cases drifted",
    )

    caller, caller_raw = _read_copy_report(work / "retained-native-caller.json")
    for variant, prov in caller["providers"].items():
        lock_bytes = (work / f"{variant}.lock").read_bytes()
        _require(_sha256(lock_bytes) == prov["lock_sha256"], f"provider lock {variant} digest mismatch")

    cur_fp = footprint["observations"]["baseline"]
    prev_fp = footprint["observations"]["previous-adapter"]
    local_qual: dict[str, Any] = {
        "receipt_sha256": _sha256(qual_raw),
        "laws_source_sha256": laws_sha,
        "theorems": len(qual["rocq_laws_theorems"]),
        "axioms": qual["rocq_laws_axioms"],
        "compcert_assembly_sha256": qual["frozen_c_client"]["compcert"]["assembly_sha256"],
        "holdfast_adapter_sha256": qual["frozen_c_client"]["adapter_sha256"],
        "purecap_footprint": {
            "receipt_sha256": _sha256(footprint_raw),
            "current_text_bytes": cur_fp["text_bytes"],
            "previous_text_bytes": prev_fp["text_bytes"],
            "current_retired": cur_fp["retired"],
            "previous_retired": prev_fp["retired"],
        },
        "fault_controls": sorted(qual["fault_controls"]),
    }
    if "live_id_binding" in source_example:
        local_qual["live_id_binding"] = source_example["live_id_binding"]
    if adapter_changes:
        local_qual["reviewed_adapter_changes"] = adapter_changes
    if reviewed_copy_digests:
        local_qual["source_example_changes"] = reviewed_copy_digests
    elif source_example["gallina_sha256"] == prior_source_example["gallina_sha256"]:
        local_qual["matching_gallina_sha256"] = source_example["gallina_sha256"]
    rev_replay = qual.get("revised_adapter_target_replay")
    if rev_replay is not None:
        _require(isinstance(rev_replay, dict), "revised_adapter_target_replay must be a JSON object")
        _require(rev_replay.get("compcert_replayed") is True, "revised_adapter_target_replay.compcert_replayed must be True")
        _require(
            rev_replay.get("installed_admission_claimed") is False,
            "revised_adapter_target_replay.installed_admission_claimed must be False",
        )
        fp_ctrls = cast(Mapping[str, Any], rev_replay.get("footprint_controls", {}))
        _require(
            isinstance(fp_ctrls.get("positive"), dict) and fp_ctrls["positive"].get("passed") is True,
            "revised_adapter_target_replay positive footprint control must pass",
        )
        neg_ctrls = cast(Mapping[str, Mapping[str, Any]], fp_ctrls.get("negative_controls", {}))
        _require(
            len(neg_ctrls) >= 5 and all(item.get("caught") is True for item in neg_ctrls.values()),
            f"revised_adapter_target_replay negative controls failed: {neg_ctrls!r}",
        )
        local_qual["revised_adapter_target_replay"] = {
            "compcert_replayed": True,
            "footprint_assembly_sha256": rev_replay["footprint_assembly_sha256"],
            "footprint_fault_controls": sorted(neg_ctrls),
            "installed_admission_claimed": False,
        }
    comparison = {
        "schema": previous_comp["schema"],
        "replay_mode": "full",
        "driver_path": "tools/vos/holdfast_pin_replay.py",
        "driver_sha256": _sha256_file(root / "tools/vos/holdfast_pin_replay.py"),
        "holdfast_revision": target_revision,
        "previous_holdfast_revision": previous_rev,
        "previous_manifest": {"path": str(prev_entry_path.relative_to(root).as_posix()), "sha256": q25bb_entry["sha256"]},
        "verifiedos_validation_revision": _git(root, "rev-parse", "HEAD").decode("utf-8").strip(),
        "holdfast_toolchain_tree": _git(source, "rev-parse", f"{target_revision}:tools/toolchain").decode("utf-8").strip(),
        "unchanged_holdfast_client_closure_sha256": _without(closure, *closure_changes),
        **policy_fields,
        "frozen_source_revision": copy_q25bb_client.FROZEN_SOURCE_REVISION,
        "prepared_outputs_matched": len(record["outputs"]),
        "standalone_c17_syntax_exit": syntax["returncode"],
        "matching_target_elfs_and_normalized_traces": 1 + len(current_cases),
        "matching_native_exit_comparisons": len(parity["parity_checks"]),
        "stale_pin_refusal": stale_refusal,
        "fixed_development_join": {
            "service_rx_bytes": size,
            "service_rx_sha256": _sha256(code),
            "public_abi_offsets": entries,
        },
        "holdfast_local_qualification": local_qual,
        "holdfast_package_cases": package_summary,
        "holdfast_retained_native_caller": {
            "receipt_sha256": _sha256(caller_raw),
            "independent_stale_provider_lock_log_sha256": _sha256_file(work / "stale-provider-lock.log"),
            "caller_object_sha256": caller["caller_object_sha256"],
            "abi_sha256": caller["abi_sha256"],
            "provider_lock_sha256": {v: p["lock_sha256"] for v, p in caller["providers"].items()},
        },
        **copy_q25bb_client.NON_ACCEPTANCE_FLAGS,
    }
    if closure_changes:
        comparison["holdfast_client_closure_changes"] = closure_changes
    if compiler_change:
        comparison["compiler_change"] = compiler_change
    _write_json(work / "comparison.json", comparison)

    member_sources: list[tuple[str, Path]] = [
        ("adapter-footprint.json", footprint_dir / "report.json"),
        ("comparison.json", work / "comparison.json"),
        ("controls.json", target_dir / "controls.json"),
        ("envelope.json", target_dir / "envelope.json"),
        ("guest-focused-tests.log", work / "guest-focused-tests.log"),
        ("guest-package-tests.log", work / "guest-package-tests.log"),
        ("holdfast-qualification.json", work / "holdfast-qualification.json"),
        ("native-parity.json", target_dir / "native-parity.json"),
        ("original.lock", work / "original.lock"),
        ("package-cases.json", work / "package-cases.json"),
        ("reordered.lock", work / "reordered.lock"),
        ("report.json", target_dir / "report.json"),
        ("retained-native-caller.json", work / "retained-native-caller.json"),
        ("source-record.json", recorded),
        ("stale-provider-lock.log", work / "stale-provider-lock.log"),
        ("syntax.json", work / "syntax.json"),
    ]
    members = [retained_evidence.Member(src, name) for name, src in member_sources]
    return comparison, members


def _stage_bundle_members(
    staging_dir: Path,
    bundle_name: str,
    members: list[retained_evidence.Member],
) -> list[dict[str, str]]:
    staged: list[dict[str, str]] = []
    bundle_stage = staging_dir / bundle_name
    for member in members:
        dest = bundle_stage / member.path
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(member.source, dest)
        staged.append({
            "source_rel": f"{bundle_name}/{member.path}",
            "path": member.path,
            "encoding": member.encoding,
        })
    return staged


def stage_replay(
    root: Path,
    holdfast_repo: Path,
    *,
    target_revision: str | None = None,
    only: tuple[str, ...] | None = None,
    date_stamp: str,
    staging_dir: Path,
    lane: Path = DEFAULT_LANE,
    compiler: Path = DEFAULT_COMPILER,
    simulator_build_dir: Path = DEFAULT_SIMULATOR_BUILD,
    menhir_cache: Path = DEFAULT_MENHIR_CACHE,
    cc: str = DEFAULT_AARCH64_CC,
    acknowledge_license_change: bool = False,
    allow_gallina_change: bool = False,
    fresh: bool = False,
    prepared_pilot: Path | None = None,
    prepared_header_sha256: str | None = None,
    prepared_history_sha256: str | None = None,
    prepared_clight_sha256: str | None = None,
) -> dict[str, Any]:
    """Run selected HoldFast replays in WSL and stage bundle members under `staging_dir`."""
    pin_doc = holdfast_pin.load_pin(root)
    inspection = holdfast_pin.inspect_holdfast(holdfast_repo, pin_doc, target_revision)
    resolved = str(inspection["target_revision"])
    _require(not inspection["already_current"], f"HoldFast is already pinned at {resolved}")
    if (inspection["reuse_toml_changed"] or inspection["licenses_tree_changed"]) and not acknowledge_license_change:
        raise ValueError(
            "HoldFast REUSE.toml or LICENSES changed; inspect licensing and pass --acknowledge-license-change"
        )
    if inspection["menhir_fork_changed"] and not acknowledge_license_change:
        raise ValueError(
            "HoldFast Menhir fork pin changed; inspect licensing and pass --acknowledge-license-change"
        )

    scopes = only or holdfast_pin.REPLAY_KINDS
    if prepared_pilot is not None:
        _require(not fresh and "q25ba" in scopes, "--prepared-pilot requires Q25ba without --fresh")
    if prepared_header_sha256 is not None:
        _require(prepared_pilot is not None and holdfast_handoff_census.requires_packet_header(resolved)
                 and re.fullmatch(r"[0-9a-f]{64}", prepared_header_sha256) is not None,
                 "--prepared-header-sha256 requires --prepared-pilot, a header replay and a lowercase SHA-256")
    if prepared_history_sha256 is not None:
        _require(prepared_pilot is not None and holdfast_handoff_census.requires_packet_instance(resolved)
                 and re.fullmatch(r"[0-9a-f]{64}", prepared_history_sha256) is not None,
                 "--prepared-history-sha256 requires --prepared-pilot, protected histories and a lowercase SHA-256")
    for scope in scopes:
        _require(scope in holdfast_pin.REPLAY_KINDS, f"unknown replay scope: {scope!r}")
    prepared_clight = None
    if prepared_clight_sha256 is not None:
        _require(prepared_header_sha256 is not None and prepared_history_sha256 is not None,
                 "prepared Clight reports require both instance and history reports")
        prepared_clight = holdfast_pilot.prepared_clight(lane / "evidence", prepared_clight_sha256, resolved)

    simulator = simulator_build_dir / "c_emulator/sail_riscv_sim"
    for binary in (compiler, simulator, Path(cc)):
        _require(binary.is_file(), f"required native toolchain executable missing: {binary}")

    staging_dir.mkdir(parents=True, exist_ok=True)
    with FileLock(lane.with_suffix(".lock")):
        _log(f"preparing HoldFast clone at {resolved[:7]}")
        source, build_root = prepare_holdfast_clone(
            holdfast_repo,
            resolved,
            lane,
            menhir_cache,
            str(inspection["menhir_fork_revision"]),
            warm_toolchain=False,
        )
        short = resolved[:7]

        q25ba_reuse = (
            _q25ba_reuse_check(
                root, source, pin_doc, resolved, compiler, simulator_build_dir,
                fresh=fresh, allow_gallina_change=allow_gallina_change,
            )
            if "q25ba" in scopes and not fresh and not allow_gallina_change and prepared_pilot is None
            else None
        )
        q25bb_reuse = (
            _q25bb_reuse_check(root, source, pin_doc, resolved, compiler, simulator, fresh=fresh)
            if "q25bb" in scopes and not fresh and not allow_gallina_change
            else None
        )
        need_warmup = ("q25ba" in scopes and q25ba_reuse is None) or ("q25bb" in scopes and q25bb_reuse is None)
        if need_warmup:
            _warm_holdfast_toolchain(source, lane, build_root)

        def _run_scope(scope: str) -> tuple[dict[str, Any], dict[str, Any]]:
            if scope == "q35":
                _log(f"running Q35 native handoff rebind at {short}")
                q35_report, q35_members = rebind_q35(root, source, pin_doc, resolved, lane)
                bundle_name = f"holdfast-q35-{short}-{date_stamp}"
                return (
                    {"focused_tests": q35_report["focused_tests"]},
                    {
                        "bundle_name": bundle_name,
                        "note_rel": "docs/assurance/sail-memory-bindings.md",
                        "label": f"Native Q35 handoff at {short}",
                        "members": _stage_bundle_members(staging_dir, bundle_name, q35_members),
                    },
                )
            if scope == "q25ba":
                _log(f"running Q25ba packet-validator replay at {short}")
                q25ba_comp, q25ba_members = replay_q25ba(
                    root, source, build_root, pin_doc, resolved, lane, compiler, simulator_build_dir,
                    allow_gallina_change=allow_gallina_change,
                    fresh=fresh,
                    prepared_pilot=prepared_pilot,
                    prepared_header_sha256=prepared_header_sha256,
                    prepared_history_sha256=prepared_history_sha256,
                    prepared_clight=prepared_clight,
                    reuse_ctx=q25ba_reuse,
                )
                bundle_name = f"holdfast-q25ba-{short}-{date_stamp}"
                return (
                    {
                        "replay_mode": q25ba_comp["replay_mode"],
                        "focused_test_cases": q25ba_comp["focused_test_cases"],
                        "portable_handoff_verification": q25ba_comp["portable_handoff_verification"],
                    },
                    {
                        "bundle_name": bundle_name,
                        "note_rel": "PLAN.md",
                        "label": f"Packet-validator development replay at `{short}`",
                        "members": _stage_bundle_members(staging_dir, bundle_name, q25ba_members),
                    },
                )
            _log(f"running Q25bb copy-service replay at {short}")
            q25bb_comp, q25bb_members = replay_q25bb(
                root, source, build_root, pin_doc, resolved, lane, compiler, simulator, cc,
                allow_gallina_change=allow_gallina_change,
                fresh=fresh,
                reuse_ctx=q25bb_reuse,
            )
            bundle_name = f"holdfast-q25bb-pin-{short}-{date_stamp}"
            return (
                {
                    "replay_mode": q25bb_comp["replay_mode"],
                    "matching_target_elfs": q25bb_comp["matching_target_elfs_and_normalized_traces"],
                    "matching_native_exits": q25bb_comp["matching_native_exit_comparisons"],
                },
                {
                    "bundle_name": bundle_name,
                    "note_rel": "PLAN.md",
                    "label": f"Copy-service development replay at `{short}`",
                    "members": _stage_bundle_members(staging_dir, bundle_name, q25bb_members),
                },
            )

        results: dict[str, Any] = {}
        bundles: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=len(scopes)) as pool:
            scope_futures = {scope: pool.submit(_run_scope, scope) for scope in scopes}
            for scope in scopes:
                res, bundle = scope_futures[scope].result()
                results[scope] = res
                bundles[scope] = bundle

    staging_doc = {
        "schema": "verifiedos-holdfast-pin-staging/1",
        "previous_revision": inspection["current_revision"],
        "target_revision": resolved,
        "reuse_toml_sha256": inspection["reuse_toml_sha256"],
        "licenses_tree_oid": inspection["licenses_tree_oid"],
        "menhir_fork_revision": inspection["menhir_fork_revision"],
        "results": results,
        "bundles": bundles,
    }
    _write_json(staging_dir / "staging.json", staging_doc)
    return staging_doc


def publish_staged(
    root: Path,
    staging_path: Path,
    *,
    keep_staging: bool = False,
) -> dict[str, Any]:
    """Publish staged HoldFast replay bundles on the host, advance `tools/holdfast-pin.json`, and sync docs."""
    staging_file = staging_path.resolve(strict=True)
    staging_dir = staging_file.parent
    staging_doc = json.loads(staging_file.read_text(encoding="utf-8"))
    _require(
        isinstance(staging_doc, dict) and staging_doc.get("schema") == "verifiedos-holdfast-pin-staging/1",
        f"invalid staging manifest: {staging_file}",
    )

    pin_doc = holdfast_pin.load_pin(root)
    resolved = str(staging_doc["target_revision"])
    results = cast(dict[str, Any], json.loads(json.dumps(staging_doc.get("results", {}))))
    new_replays: dict[str, dict[str, str]] = {}
    published_bundles: list[str] = []

    bundles = cast(Mapping[str, Mapping[str, Any]], staging_doc["bundles"])
    for kind, spec in bundles.items():
        _require(kind in holdfast_pin.REPLAY_KINDS, f"unknown replay kind in staging: {kind!r}")
        bundle_name = str(spec["bundle_name"])
        note_rel = str(spec["note_rel"])
        label = str(spec["label"])
        raw_members = cast(list[Mapping[str, str]], spec["members"])
        members: list[retained_evidence.Member] = []
        for entry in raw_members:
            source = (staging_dir / entry["source_rel"]).resolve(strict=True)
            _require(source.is_relative_to(staging_dir), f"escaping staged source path: {entry['source_rel']}")
            members.append(retained_evidence.Member(source, entry["path"], entry.get("encoding", "identity")))
        _log(f"retaining {kind} bundle {bundle_name}")
        bundle = retained_evidence.produce(
            root,
            bundle_name,
            members,
            note=root / note_rel,
            label=label,
        )
        new_replays[kind] = {"path": f"{bundle_name}/manifest.json", "sha256": bundle.sha256}
        results.setdefault(kind, {})["manifest"] = new_replays[kind]
        published_bundles.append(f"{holdfast_pin.EVIDENCE_REL}/{bundle_name}")

    sync_result: dict[str, list[str]] | None = None
    paths_to_stage: list[str] = []
    if new_replays:
        updated_pin = holdfast_pin.advance_pin_record(
            pin_doc,
            resolved,
            new_replays,
            reuse_toml_sha256=str(staging_doc["reuse_toml_sha256"]),
            licenses_tree_oid=str(staging_doc["licenses_tree_oid"]),
            menhir_fork_revision=str(staging_doc["menhir_fork_revision"]),
        )
        holdfast_pin.write_pin(root, updated_pin)
        sync_result = holdfast_pin.sync_documents(root, updated_pin)
        if set(new_replays) == set(holdfast_pin.REPLAY_KINDS):
            _log("verifying updated pin, retained bundles, and synced docs")
            findings = holdfast_pin.check_pin(root)
            _require(not findings, "post-publish holdfast-pin check failed:\n  " + "\n  ".join(findings))
        paths_to_stage = sorted({
            holdfast_pin.PIN_FILE,
            *sync_result["changed"],
            *published_bundles,
        })

    out_root = (root / "out").resolve()
    if not keep_staging and staging_dir.is_relative_to(out_root) and staging_dir != out_root:
        shutil.rmtree(staging_dir)

    return {
        "previous_revision": staging_doc["previous_revision"],
        "target_revision": resolved,
        "retained": True,
        "replays": results,
        "synced_documents": sync_result,
        "paths_to_stage": paths_to_stage,
    }


def run_update(
    root: Path,
    holdfast_repo: Path,
    *,
    target_revision: str | None = None,
    only: tuple[str, ...] | None = None,
    date_stamp: str,
    staging_dir: Path | None = None,
    lane: Path = DEFAULT_LANE,
    compiler: Path = DEFAULT_COMPILER,
    simulator_build_dir: Path = DEFAULT_SIMULATOR_BUILD,
    menhir_cache: Path = DEFAULT_MENHIR_CACHE,
    cc: str = DEFAULT_AARCH64_CC,
    retain: bool = True,
    keep_staging: bool = False,
    acknowledge_license_change: bool = False,
    allow_gallina_change: bool = False,
    fresh: bool = False,
) -> dict[str, Any]:
    """Run all selected HoldFast pin replays, retain new bundles, and sync pin metadata/docs."""
    effective_staging = staging_dir or (root / "out/holdfast-pin-staging")
    staged = stage_replay(
        root,
        holdfast_repo,
        target_revision=target_revision,
        only=only,
        date_stamp=date_stamp,
        staging_dir=effective_staging,
        lane=lane,
        compiler=compiler,
        simulator_build_dir=simulator_build_dir,
        menhir_cache=menhir_cache,
        cc=cc,
        acknowledge_license_change=acknowledge_license_change,
        allow_gallina_change=allow_gallina_change,
        fresh=fresh,
    )
    if not retain:
        return {
            "previous_revision": staged["previous_revision"],
            "target_revision": staged["target_revision"],
            "retained": False,
            "staging_manifest": str(effective_staging / "staging.json"),
            "replays": staged["results"],
            "synced_documents": None,
        }
    return publish_staged(root, effective_staging / "staging.json", keep_staging=keep_staging)
