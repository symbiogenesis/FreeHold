# SPDX-License-Identifier: Apache-2.0
"""Check a bounded scalar release-dossier fixture, never a production release."""

import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from filelock import FileLock

from vos import receipts
from vos.atomic import atomic_path
from vos.composer import canonical_bytes
from vos.jsonutil import unique_object

SCOPE = "scalar-dossier-fixture"
IDENTITIES = frozenset({
    "profile", "roster", "source_closure", "image", "checker", "schedule", "policy",
    "devicetree", "operating_points", "reservations", "rtl", "netlist", "mask", "lot",
})
CATEGORIES = frozenset({
    "member", "core", "endpoint", "cpu_path", "dma_path", "transition", "workload",
})
_HEADER = {"schema_version", "scope"}
_COMMON = {"configuration", "population", "protections_enabled"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")


class DossierError(ValueError):
    """A dossier is incomplete, inconsistent or not independently bound."""


def _object(value: object, where: str, keys: set[str] | frozenset[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict) or (keys is not None and value.keys() != keys):
        raise DossierError(f"{where}: invalid object fields")
    return value


def _name(value: object, where: str) -> str:
    if not isinstance(value, str) or _NAME.fullmatch(value) is None:
        raise DossierError(f"{where}: invalid name")
    return value


def _sha(value: object, where: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise DossierError(f"{where}: invalid SHA-256")
    return value


def _names(value: object, where: str) -> set[str]:
    if not isinstance(value, list):
        raise DossierError(f"{where}: expected name list")
    names = {_name(item, where) for item in value}
    if len(names) != len(value):
        raise DossierError(f"{where}: duplicate name")
    return names


def _hashes(value: object, where: str, keys: set[str] | frozenset[str]) -> dict[str, str]:
    return {name: _sha(digest, f"{where}/{name}")
            for name, digest in _object(value, where, keys).items()}


def _record(data: bytes, where: str, fields: set[str]) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise DossierError(f"{where}: unreadable JSON: {error}") from error
    row = _object(value, where, fields | _HEADER)
    if type(row["schema_version"]) is not int or row["schema_version"] != 1 or row["scope"] != SCOPE:
        raise DossierError(f"{where}: invalid fixture scope or version")
    return row


def _population(value: object) -> dict[str, set[str]]:
    rows = {kind: _names(names, f"population/{kind}")
            for kind, names in _object(value, "population", CATEGORIES).items()}
    if any(not names for kind, names in rows.items() if kind != "dma_path"):
        raise DossierError("population: required scalar category is empty")
    return rows


def _configuration(value: object, expected: dict[str, str], where: str) -> None:
    bound = _hashes(value, where, IDENTITIES)
    for name in sorted(IDENTITIES):
        if bound[name] != expected[name]:
            raise DossierError(f"{where}/{name}: configuration differs")


def _protections(value: object, where: str) -> None:
    if value is not True:
        raise DossierError(f"{where}: protections are not enabled")


def _bytes_hashes(blobs: Mapping[str, bytes], expected: dict[str, str], where: str) -> None:
    if blobs.keys() != expected.keys():
        raise DossierError(f"{where}: byte population differs")
    for name, digest in expected.items():
        if not isinstance(blobs[name], bytes) or receipts.digest_bytes(blobs[name]) != digest:
            raise DossierError(f"{where}/{name}: reviewed digest differs")


def _closure(graph: dict[str, set[str]], roots: set[str]) -> tuple[str, ...]:
    """Return dependency-first order, refusing cycles and orphaned evidence."""
    done: dict[str, None] = {}
    active: set[str] = set()
    for root in sorted(roots):
        work = [(root, False)]
        while work:
            name, exit_node = work.pop()
            if exit_node:
                active.remove(name)
                done[name] = None
            elif name not in done:
                if name in active:
                    raise DossierError(f"claim/{name}: cyclic dependency")
                active.add(name)
                work.append((name, True))
                work.extend((dependency, False) for dependency in sorted(graph[name]))
    if done.keys() != graph.keys():
        raise DossierError("claims: orphaned evidence")
    return tuple(done)


@dataclass(frozen=True)
class _Inspection:
    verdict: dict[str, object]
    configuration: dict[str, str]
    population: dict[str, set[str]]
    claims: dict[str, Any]
    order: tuple[str, ...]
    evidence: dict[str, bytes]


def check(review_bytes: bytes, review_sha256: str, manifest_bytes: bytes,
          configuration_bytes: Mapping[str, bytes], receipt_bytes: Mapping[str, bytes]) -> dict[str, object]:
    """Check independently reviewed bytes and the complete structural fixture join.

    [The product-gate checkpoint](../../docs/implementation/contracts/product-gate.md#7-bounded-scalar-dossier-closure-reader)
    requires the caller to supply the independent expectation identity, not obtain
    it from the candidate manifest. Actual proof, physical and signature replays
    are outside this fixture. There is no production-release path.
    """
    return _inspect(review_bytes, review_sha256, manifest_bytes, configuration_bytes, receipt_bytes).verdict


def _inspect(review_bytes: bytes, review_sha256: str, manifest_bytes: bytes,
             configuration_bytes: Mapping[str, bytes], receipt_bytes: Mapping[str, bytes]) -> _Inspection:
    if receipts.digest_bytes(review_bytes) != _sha(review_sha256, "review identity"):
        raise DossierError("review: independent expectation digest differs")
    review = _record(review_bytes, "review", _COMMON | {"claims"})
    manifest = _record(manifest_bytes, "manifest", _COMMON | {"review_sha256", "receipts"})
    if manifest["review_sha256"] != review_sha256:
        raise DossierError("manifest: independent expectation identity differs")
    config = _hashes(review["configuration"], "review configuration", IDENTITIES)
    _configuration(manifest["configuration"], config, "manifest configuration")
    configuration_snapshots = dict(configuration_bytes)
    _bytes_hashes(configuration_snapshots, config, "configuration")
    _protections(review["protections_enabled"], "review")
    _protections(manifest["protections_enabled"], "manifest")

    population = _population(review["population"])
    candidate = _population(manifest["population"])
    for kind in sorted(CATEGORIES):
        if population[kind] != candidate[kind]:
            raise DossierError(f"population/{kind}: differs from review")
    subjects = {(kind, name) for kind, names in population.items() for name in names}
    covered: set[tuple[str, str]] = set()
    roots: set[str] = set()
    graph: dict[str, set[str]] = {}
    assumptions: dict[str, set[str]] = {}
    reviewed_digests: dict[str, str] = {}
    claims = _object(review["claims"], "claims")
    for name, raw in sorted(claims.items()):
        _name(name, "claim identity")
        where = f"claim/{name}"
        claim = _object(raw, where, {"subject", "dependencies", "assumptions", "receipt_sha256"})
        subject = _object(claim["subject"], f"{where}/subject", {"category", "id"})
        kind = _name(subject["category"], f"{where}/category")
        identifier = _name(subject["id"], f"{where}/id")
        if kind == "auxiliary":
            if identifier != name:
                raise DossierError(f"{where}: auxiliary subject must name its claim")
        else:
            key = (kind, identifier)
            if key not in subjects or key in covered:
                raise DossierError(f"{where}: unknown or duplicate population subject")
            covered.add(key)
            roots.add(name)
        dependencies = _names(claim["dependencies"], f"{where}/dependencies")
        if not dependencies <= claims.keys():
            raise DossierError(f"{where}: undeclared dependency")
        graph[name] = dependencies
        assumptions[name] = _names(claim["assumptions"], f"{where}/assumptions")
        reviewed_digests[name] = _sha(claim["receipt_sha256"], f"{where}/receipt")
    if covered != subjects:
        raise DossierError("claims: omitted population subject")
    order = _closure(graph, roots)

    manifest_digests = _hashes(manifest["receipts"], "manifest receipts", set(claims))
    if manifest_digests != reviewed_digests:
        raise DossierError("manifest receipts: differ from independent review")
    receipt_snapshots = dict(receipt_bytes)
    _bytes_hashes(receipt_snapshots, reviewed_digests, "receipts")
    for name in sorted(claims):
        where = f"receipt/{name}"
        entry = _record(receipt_snapshots[name], where,
                        {"claim", "configuration", "protections_enabled", "dependencies",
                         "assumptions", "verdict"})
        if entry["claim"] != name or entry["verdict"] != "fixture-pass":
            raise DossierError(f"{where}: claim identity or verdict differs")
        _configuration(entry["configuration"], config, f"{where}/configuration")
        _protections(entry["protections_enabled"], where)
        if _names(entry["assumptions"], f"{where}/assumptions") != assumptions[name]:
            raise DossierError(f"{where}: assumptions differ from review")
        expected_dependencies = {dependency: reviewed_digests[dependency] for dependency in graph[name]}
        if _hashes(entry["dependencies"], f"{where}/dependencies", graph[name]) != expected_dependencies:
            raise DossierError(f"{where}: dependency identities differ from review")

    verdict: dict[str, object] = {
        "scope": SCOPE, "tier": "research-structure", "decision": "fixture-pass",
        "production_release": False, "review_sha256": review_sha256,
        "manifest_sha256": receipts.digest_bytes(manifest_bytes),
        "claims_checked": len(claims), "subjects_covered": len(subjects),
    }
    return _Inspection(verdict, config, population, claims, order, receipt_snapshots)


@dataclass(frozen=True, kw_only=True)
class Trial:
    """Candidate and independent scalar trial observations, supplied as separate inputs."""

    review: bytes
    review_sha256: str
    manifest: bytes
    configuration: Mapping[str, bytes]
    evidence: Mapping[str, bytes]
    synthetic_inputs: bytes
    workload_conditions: bytes
    observations: bytes
    observations_sha256: str


@dataclass(frozen=True)
class Witness:
    name: str
    subject: tuple[str, str]
    receipt: bytes
    dependencies: tuple[tuple[str, str], ...]
    synthetic_inputs: bytes
    workload_conditions: bytes


@dataclass(frozen=True)
class TrialResult:
    """An immutable fixture receipt and the checker's actual replay partition."""

    snapshot: bytes
    replayed: tuple[str, ...]
    reused: tuple[str, ...]

    @property
    def root(self) -> str:
        return receipts.digest_bytes(self.snapshot)


_DENIED = {"holder_secrets", "active_grants", "production_outputs", "rollback_control"}
_OBSERVED = _COMMON | {
    "prior_sha256", "manifest_sha256", "admitted_image_sha256", "isolated_from_prior", "access",
    "synthetic_only", "synthetic_inputs_sha256", "workload_conditions_sha256", "replay_sha256",
}
_SNAPSHOT = {
    "review_sha256", "manifest_sha256", "observations_sha256", "prior_sha256",
    "production_release", "tier", "claim_keys",
}


def _prior_keys(snapshot: bytes | None, expected: str | None) -> dict[str, str]:
    if expected is None and snapshot is None:
        return {}
    if (type(snapshot) is not bytes or expected is None
            or receipts.digest_bytes(snapshot) != _sha(expected, "prior identity")):
        raise DossierError("prior: missing or stale fixture snapshot")
    return _snapshot(snapshot)[0]


def _snapshot(data: bytes) -> tuple[dict[str, str], str | None]:
    row = _record(data, "prior", _SNAPSHOT)
    if row["production_release"] is not False or row["tier"] != "research-structure":
        raise DossierError("prior: expected a quarantined trial")
    for field in ("review_sha256", "manifest_sha256", "observations_sha256"):
        _sha(row[field], f"prior/{field}")
    predecessor = None if row["prior_sha256"] is None else _sha(row["prior_sha256"], "prior/predecessor")
    keys = _object(row["claim_keys"], "prior/claim_keys")
    if not keys:
        raise DossierError("prior: empty claim set")
    return {_name(name, "prior claim"): _sha(value, "prior key") for name, value in keys.items()}, predecessor


def _trial_context(trial: Trial, checked: _Inspection, prior_sha256: str | None,
                   replay_sha256: str) -> str:
    if receipts.digest_bytes(trial.observations) != _sha(trial.observations_sha256, "observations"):
        raise DossierError("trial: independent observation digest differs")
    row = _record(trial.observations, "trial", _OBSERVED)
    if row["prior_sha256"] != prior_sha256:
        raise DossierError("trial: predecessor differs")
    if row["manifest_sha256"] != checked.verdict["manifest_sha256"]:
        raise DossierError("trial: observations cover another manifest")
    if row["admitted_image_sha256"] != checked.configuration["image"]:
        raise DossierError("trial: admission covers another image")
    _configuration(row["configuration"], checked.configuration, "trial configuration")
    if _population(row["population"]) != checked.population:
        raise DossierError("trial: exercised population differs")
    _protections(row["protections_enabled"], "trial")
    access = _object(row["access"], "trial/access", _DENIED)
    if (row["isolated_from_prior"] is not True or row["synthetic_only"] is not True
            or any(value is not False for value in access.values())):
        raise DossierError("trial: isolation refused")
    for field, data in (("synthetic_inputs", trial.synthetic_inputs),
                        ("workload_conditions", trial.workload_conditions)):
        if type(data) is not bytes or not data or row[f"{field}_sha256"] != receipts.digest_bytes(data):
            raise DossierError(f"trial: missing or mismatched {field}")
    if row["replay_sha256"] != _sha(replay_sha256, "replay identity"):
        raise DossierError("trial: evidence checker differs")

    # Manifest and predecessor are fresh joins on every trial. The manifest
    # commits to all receipts, including siblings a claim does not consume.
    context = {k: v for k, v in row.items() if k not in {"prior_sha256", "manifest_sha256"}}
    return receipts.digest_bytes(canonical_bytes(context))


def prepare(trial: Trial, *, replay: Callable[[Witness], bool], replay_sha256: str,
            prior: bytes | None, prior_sha256: str | None) -> TrialResult:
    """Check the complete candidate and replay each new witness after its dependencies.

    The caller supplies the trusted checker with its identity, independent review
    and observation digests, and the current accepted fixture root. No candidate
    record can authorize skipping checks or enable production release.
    """
    if not callable(replay):
        raise DossierError("trial: missing evidence checker")
    if any(type(data) is not bytes for data in (trial.review, trial.manifest, trial.observations)):
        raise DossierError("trial: expected immutable record bytes")
    previous = _prior_keys(prior, prior_sha256)
    checked = _inspect(trial.review, trial.review_sha256, trial.manifest,
                       trial.configuration, trial.evidence)
    context = _trial_context(trial, checked, prior_sha256, replay_sha256)
    keys: dict[str, str] = {}
    replayed: list[str] = []
    reused: list[str] = []
    for name in checked.order:
        claim = checked.claims[name]
        # A receipt omits the reviewed subject. Carry that binding transitively
        # even when every dependency still presents identical receipt bytes.
        dependencies = {dep: keys[dep] for dep in claim["dependencies"]}
        key = receipts.digest_bytes(canonical_bytes({
            "context": context, "name": name, "claim": claim, "dependencies": dependencies,
        }))
        if previous.get(name) == key:
            reused.append(name)
        else:
            subject = claim["subject"]
            witness = Witness(name, (subject["category"], subject["id"]), checked.evidence[name],
                              tuple(sorted(dependencies.items())), trial.synthetic_inputs,
                              trial.workload_conditions)
            if replay(witness) is not True:
                raise DossierError(f"trial/{name}: witness replay refused")
            replayed.append(name)
        keys[name] = key

    snapshot = canonical_bytes({
        "schema_version": 1, "scope": SCOPE, "tier": checked.verdict["tier"],
        "production_release": False, "prior_sha256": prior_sha256,
        "review_sha256": trial.review_sha256, "manifest_sha256": checked.verdict["manifest_sha256"],
        "observations_sha256": trial.observations_sha256, "claim_keys": keys,
    })
    return TrialResult(snapshot, tuple(replayed), tuple(reused))


def _current(directory: Path) -> bytes | None:
    if not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise DossierError("fixture directory must be absolute and must not redirect")
    path = directory / "current.json"
    if path.is_symlink() or path.resolve() != path:
        raise DossierError("fixture receipt must not redirect")
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def recover(directory: Path, *, prior_sha256: str | None, proposed_sha256: str | None) -> str | None:
    """Recognize only the current or pending root retained by the trusted caller."""
    data = _current(directory)
    if data is None and prior_sha256 is None:
        return None
    if data is None:
        raise DossierError("recovery: missing current receipt")
    root = receipts.digest_bytes(data)
    if root not in (prior_sha256, proposed_sha256):
        raise DossierError("recovery: unrecognized fixture receipt")
    _, predecessor = _snapshot(data)
    if root != prior_sha256 and predecessor != prior_sha256:
        raise DossierError("recovery: proposal belongs to a different predecessor")
    return root


def promote(directory: Path, trial: Trial, *, prior_sha256: str | None,
            replay: Callable[[Witness], bool], replay_sha256: str,
            remember_proposal: Callable[[str], bool]) -> TrialResult:
    """Publish one complete quarantined receipt in a caller-owned private directory.

    The trusted caller retains both recovery choices before replacement and
    reconciles them with [recover](release_dossier.py#recover) after interruption.
    Only a research receipt is published. This never selects a boot image.
    """
    prior = _current(directory)
    result = prepare(trial, replay=replay, replay_sha256=replay_sha256,
                     prior=prior, prior_sha256=prior_sha256)
    lock = directory / ".promotion.lock"
    if lock.is_symlink() or lock.resolve() != lock:
        raise DossierError("fixture lock must not redirect")
    with FileLock(lock, timeout=30, fallback_to_soft=False):
        if _current(directory) != prior:
            raise DossierError("promotion: predecessor changed during checking")
        with atomic_path(directory / "current.json") as pending:
            with pending.open("wb") as stream:
                stream.write(result.snapshot)
                stream.flush()
                os.fsync(stream.fileno())
            if remember_proposal(result.root) is not True:
                raise DossierError("promotion: proposal retention refused")
            if _current(directory) != prior or receipts.digest(pending) != result.root:
                raise DossierError("promotion: receipt changed before publication")
    return result
