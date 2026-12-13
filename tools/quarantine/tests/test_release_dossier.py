# SPDX-License-Identifier: Apache-2.0
"""Check structural scalar closure with independent identities, never production claims."""

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Never
from unittest.mock import patch

from quarantine import release_dossier as dossier
from tests.harness import Case, ensure
from vos import jsonc, receipts

ROOT = Path(__file__).resolve().parents[3]
BASIS = "fixture-basis"
WORKLOAD = "workload/scalar-copy"
CHECKER = receipts.digest_bytes(b"fixture evidence replayer")


def _encode(row: dict[str, Any]) -> bytes:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass
class Fixture:
    review: dict[str, Any]
    manifest: dict[str, Any]
    configuration: dict[str, bytes]
    evidence: dict[str, bytes]

    def check(self) -> dict[str, object]:
        review = _encode(self.review)
        return dossier.check(review, receipts.digest_bytes(review), _encode(self.manifest),
                             self.configuration, self.evidence)

    def rebind_review(self) -> None:
        self.manifest["review_sha256"] = receipts.digest_bytes(_encode(self.review))

    def mutate_receipt(self, name: str, mutate: Callable[[dict[str, Any]], None],
                       *, reviewed: bool = False) -> None:
        row = json.loads(self.evidence[name])
        mutate(row)
        data = _encode(row)
        digest = receipts.digest_bytes(data)
        self.manifest["receipts"][name] = digest
        self.evidence[name] = data
        if reviewed:
            self.review["claims"][name]["receipt_sha256"] = digest
            self.rebind_review()


def _fixture() -> Fixture:
    composition = (ROOT / "tools/composer/m8a-composition.json").read_bytes()
    source = json.loads(composition)
    profile = ROOT / source["configuration"]["path"]
    profile_bytes = profile.read_bytes()
    rot_bytes = (ROOT / "model/config/verifiedos-rot.json").read_bytes()
    # The member and selected hart populations come from the independent scalar
    # fixture inputs; endpoint, path, transition and workload facts below are
    # synthetic, exercising join consistency rather than representing a product.
    members = [row["id"] for row in source["members"]]
    main_hart = json.loads(jsonc.strip_comments(profile_bytes.decode()))["platform"]["hartid"]
    rot_hart = json.loads(jsonc.strip_comments(rot_bytes.decode()))["platform"]["hartid"]
    population = {
        "member": members,
        "core": [f"main-hart-{main_hart}", f"rot-hart-{rot_hart}"],
        "endpoint": ["copy"],
        "cpu_path": ["main-copy"],
        "dma_path": ["fixture-dma"],
        "transition": ["restart"],
        "workload": ["scalar-copy"],
    }
    artifacts = {identity: f"synthetic scalar fixture {identity}".encode()
                 for identity in dossier.IDENTITIES}
    artifacts.update({
        "profile": _encode({"main": receipts.digest_bytes(profile_bytes), "rot": receipts.digest_bytes(rot_bytes)}),
        "roster": (ROOT / source["roster"]).read_bytes(),
        "source_closure": composition,
        "checker": (ROOT / "tools/vos/admission_production.py").read_bytes(),
    })
    configuration = {name: receipts.digest_bytes(blob) for name, blob in artifacts.items()}
    header = {"schema_version": 1, "scope": dossier.SCOPE}
    claims: dict[str, Any] = {}
    evidence: dict[str, bytes] = {}

    def claim(name: str, category: str, identifier: str, dependencies: list[str],
              assumptions: list[str]) -> None:
        entry = {**header, "claim": name, "configuration": configuration,
                 "protections_enabled": True, "assumptions": assumptions,
                 "dependencies": {dep: receipts.digest_bytes(evidence[dep]) for dep in dependencies},
                 "verdict": "fixture-pass"}
        evidence[name] = _encode(entry)
        claims[name] = {"subject": {"category": category, "id": identifier},
                        "dependencies": dependencies, "assumptions": assumptions,
                        "receipt_sha256": receipts.digest_bytes(evidence[name])}

    claim(BASIS, "auxiliary", BASIS, [], ["FixtureSyntheticPremise"])
    claim("support", "auxiliary", "support", [BASIS], [])
    for kind, identifiers in population.items():
        for identifier in identifiers:
            claim(f"{kind}/{identifier}", kind, identifier, [BASIS, "support"], [])
    common = {**header, "configuration": configuration, "population": population,
              "protections_enabled": True}
    # Round-trip to avoid review/manifest sharing mutable objects across controls.
    review = json.loads(_encode({**common, "claims": claims}))
    manifest = json.loads(_encode({
        **common, "review_sha256": receipts.digest_bytes(_encode(review)),
        "receipts": {name: row["receipt_sha256"] for name, row in claims.items()},
    }))
    return Fixture(review, manifest, artifacts, evidence)


def _refused(run: Callable[[], object], phrase: str) -> None:
    try:
        run()
    except dossier.DossierError as error:
        ensure(phrase in str(error), f"wrong refusal: {error}")
        return
    raise AssertionError(f"missing refusal: {phrase}")


def _positive() -> None:
    fixture = _fixture()
    result = fixture.check()
    ensure(result["decision"] == "fixture-pass" and result["tier"] == "research-structure"
           and result["production_release"] is False, "fixture must not authorize production")
    ensure(result["subjects_covered"] == sum(map(len, fixture.review["population"].values()))
           and result["claims_checked"] == len(fixture.evidence), "complete nonempty fixture closure")
    # A valid empty DMA category is explicit, not a missing inventory.
    name = fixture.manifest["population"]["dma_path"].pop()
    fixture.review["population"]["dma_path"].remove(name)
    label = f"dma_path/{name}"
    del fixture.manifest["receipts"][label], fixture.review["claims"][label], fixture.evidence[label]
    fixture.rebind_review()
    ensure(fixture.check()["production_release"] is False, "empty DMA category remains fixture-only")


def _drop_population(kind: str) -> None:
    fixture = _fixture()
    fixture.manifest["population"][kind].pop()
    _refused(fixture.check, "population")


def _changed_configuration(name: str) -> None:
    fixture = _fixture()
    replacement = b"other configuration identity"
    fixture.configuration[name] = replacement
    fixture.manifest["configuration"][name] = receipts.digest_bytes(replacement)
    _refused(fixture.check, f"configuration/{name}")


def _substituted_bytes() -> None:
    fixture = _fixture()
    fixture.configuration["checker"] = b"other checker"
    _refused(fixture.check, "configuration/checker: reviewed digest differs")


def _workload_different_lot() -> None:
    fixture = _fixture()
    # Even when the revised receipt digest has been independently recorded, a
    # workload that names another lot cannot join the unchanged configuration.
    fixture.mutate_receipt(WORKLOAD, lambda row: row["configuration"].update(
        lot=receipts.digest_bytes(b"different lot")), reviewed=True)
    _refused(fixture.check, f"receipt/{WORKLOAD}/configuration/lot")


def _workload_protection_disabled() -> None:
    fixture = _fixture()
    fixture.mutate_receipt(WORKLOAD, lambda row: row.update(protections_enabled=False), reviewed=True)
    _refused(fixture.check, f"receipt/{WORKLOAD}: protections")


def _manifest_protection_disabled() -> None:
    fixture = _fixture()
    fixture.manifest["protections_enabled"] = False
    _refused(fixture.check, "manifest: protections")


def _extra_assumption() -> None:
    fixture = _fixture()
    fixture.mutate_receipt(WORKLOAD, lambda row: row["assumptions"].append("UnreviewedPremise"),
                           reviewed=True)
    _refused(fixture.check, f"receipt/{WORKLOAD}: assumptions")


def _missing_dependency() -> None:
    fixture = _fixture()
    fixture.mutate_receipt(WORKLOAD, lambda row: row["dependencies"].pop(BASIS), reviewed=True)
    _refused(fixture.check, f"receipt/{WORKLOAD}/dependencies")


def _wrong_dependency() -> None:
    fixture = _fixture()
    fixture.mutate_receipt(WORKLOAD, lambda row: row["dependencies"].update(
        {BASIS: receipts.digest_bytes(b"changed dependency")}), reviewed=True)
    _refused(fixture.check, f"receipt/{WORKLOAD}: dependency identities")


def _missing_receipt() -> None:
    fixture = _fixture()
    del fixture.evidence[BASIS]
    _refused(fixture.check, "receipts: byte population differs")


def _substituted_receipt() -> None:
    fixture = _fixture()
    fixture.evidence[BASIS] = b"other dependency receipt"
    _refused(fixture.check, f"receipts/{BASIS}: reviewed digest differs")


def _recomputed_manifest_digest() -> None:
    fixture = _fixture()
    # The candidate cannot review a changed receipt by recomputing its digest.
    fixture.mutate_receipt(WORKLOAD, lambda row: row["assumptions"].append("CandidatePremise"))
    _refused(fixture.check, "manifest receipts: differ from independent review")


def _changed_review() -> None:
    fixture = _fixture()
    original = receipts.digest_bytes(_encode(fixture.review))
    fixture.review["claims"][WORKLOAD]["assumptions"].append("CandidatePremise")
    fixture.rebind_review()
    _refused(lambda: dossier.check(_encode(fixture.review), original, _encode(fixture.manifest),
                                  fixture.configuration, fixture.evidence), "review: independent")


def _omitted_claim() -> None:
    fixture = _fixture()
    del fixture.review["claims"][WORKLOAD], fixture.manifest["receipts"][WORKLOAD], fixture.evidence[WORKLOAD]
    fixture.rebind_review()
    _refused(fixture.check, "claims: omitted population subject")


def _cycle() -> None:
    fixture = _fixture()
    fixture.review["claims"][BASIS]["dependencies"] = [WORKLOAD]
    fixture.rebind_review()
    _refused(fixture.check, "cyclic dependency")


def _orphan() -> None:
    fixture = _fixture()
    fixture.review["claims"]["orphan"] = {
        "subject": {"category": "auxiliary", "id": "orphan"},
        "dependencies": [], "assumptions": [], "receipt_sha256": receipts.digest_bytes(b"orphan"),
    }
    fixture.rebind_review()
    _refused(fixture.check, "claims: orphaned evidence")


def _unknown_dependency() -> None:
    fixture = _fixture()
    fixture.review["claims"][WORKLOAD]["dependencies"].append("not-declared")
    fixture.rebind_review()
    _refused(fixture.check, "undeclared dependency")


def _duplicate_json() -> None:
    fixture = _fixture()
    review = _encode(fixture.review)
    manifest = b'{"schema_version":1,' + _encode(fixture.manifest)[1:]
    _refused(lambda: dossier.check(review, receipts.digest_bytes(review), manifest,
                                  fixture.configuration, fixture.evidence), "duplicate JSON key")


def _wrong_scope() -> None:
    fixture = _fixture()
    fixture.manifest["scope"] = "production"
    _refused(fixture.check, "manifest: invalid fixture scope")


def _unknown_field() -> None:
    fixture = _fixture()
    fixture.manifest["production_release"] = True
    _refused(fixture.check, "manifest: invalid object fields")


def _trial(fixture: Fixture, prior: dossier.TrialResult | None = None,
           *, checker: str = CHECKER, inputs: bytes = b"synthetic copy request",
           conditions: bytes = b"fixture workload envelope") -> dossier.Trial:
    manifest = _encode(fixture.manifest)
    observations = _encode({
        "schema_version": 1, "scope": dossier.SCOPE, "protections_enabled": True,
        "configuration": fixture.review["configuration"], "population": fixture.review["population"],
        "prior_sha256": prior.root if prior else None,
        "manifest_sha256": receipts.digest_bytes(manifest),
        "admitted_image_sha256": fixture.review["configuration"]["image"],
        "access": {"holder_secrets": False, "active_grants": False,
                   "production_outputs": False, "rollback_control": False},
        "isolated_from_prior": True, "synthetic_only": True,
        "synthetic_inputs_sha256": receipts.digest_bytes(inputs),
        "workload_conditions_sha256": receipts.digest_bytes(conditions), "replay_sha256": checker,
    })
    review = _encode(fixture.review)
    return dossier.Trial(
        review=review, review_sha256=receipts.digest_bytes(review), manifest=manifest,
        configuration=fixture.configuration, evidence=fixture.evidence,
        synthetic_inputs=inputs, workload_conditions=conditions,
        observations=observations, observations_sha256=receipts.digest_bytes(observations),
    )


def _alter(trial: dossier.Trial, change: Callable[[dict[str, Any]], None]) -> dossier.Trial:
    row = json.loads(trial.observations)
    change(row)
    data = _encode(row)
    return replace(trial, observations=data, observations_sha256=receipts.digest_bytes(data))


def _prepare(trial: dossier.Trial, prior: dossier.TrialResult | None = None,
             *, checker: str = CHECKER) -> dossier.TrialResult:
    seen: list[str] = []

    def replay(witness: dossier.Witness) -> bool:
        row = json.loads(witness.receipt)
        ensure(row["claim"] == witness.name and row["verdict"] == "fixture-pass", "wrong witness")
        ensure(dict(witness.dependencies).keys() == row["dependencies"].keys(), "wrong dependencies")
        ensure(witness.synthetic_inputs == trial.synthetic_inputs
               and witness.workload_conditions == trial.workload_conditions, "wrong trial data")
        seen.append(witness.name)
        return True

    result = dossier.prepare(trial, replay=replay, replay_sha256=checker,
                             prior=prior.snapshot if prior else None,
                             prior_sha256=prior.root if prior else None)
    ensure(result.replayed == tuple(seen), "report must measure actual invocations")
    ensure({*seen, *result.reused} == trial.evidence.keys()
           and len(seen) + len(result.reused) == len(trial.evidence), "incomplete partition")
    ensure(json.loads(result.snapshot)["production_release"] is False, "research tier only")
    return result


def _reuse() -> None:
    fixture = _fixture()
    first = _prepare(_trial(fixture))
    ensure(not first.reused and first.replayed[:2] == (BASIS, "support"), "dependency order")
    again = _prepare(_trial(fixture, first), first)
    ensure(not again.replayed and again.reused == first.replayed, "unchanged reuse")
    ensure(first.root != again.root, "fresh trial must bind the predecessor")
    fixture.review["claims"][WORKLOAD]["assumptions"].append("ReviewedPremise")
    fixture.mutate_receipt(WORKLOAD, lambda row: row["assumptions"].append("ReviewedPremise"),
                           reviewed=True)
    revised = _prepare(_trial(fixture, again), again)
    ensure(revised.replayed == (WORKLOAD,), "unrelated claims should remain reusable")


def _rebind_subjects() -> None:
    fixture = _fixture()
    claims = fixture.review["claims"]
    cores = [name for name in claims if claims[name]["subject"]["category"] == "core"]
    first, second = cores
    # Put the workload two edges above a core. Rebinding the two reviewed
    # subjects leaves all receipts and their dependency hashes unchanged.
    for name, dep in (("endpoint/copy", first), (WORKLOAD, "endpoint/copy")):
        claims[name]["dependencies"].append(dep)
        fixture.mutate_receipt(name, lambda row, dep=dep: row["dependencies"].update(
            {dep: receipts.digest_bytes(fixture.evidence[dep])}), reviewed=True)
    prior = _prepare(_trial(fixture))
    claims[first]["subject"], claims[second]["subject"] = claims[second]["subject"], claims[first]["subject"]
    fixture.rebind_review()
    next_trial = _trial(fixture, prior)
    revised = _prepare(next_trial, prior)
    order = revised.replayed
    ensure(set(order) == {*cores, "endpoint/copy", WORKLOAD}
           and order.index(first) < order.index("endpoint/copy") < order.index(WORKLOAD),
           "transitive subject drift must replay in dependency order")
    _refused(lambda: dossier.prepare(next_trial, replay=lambda w: w.name != WORKLOAD,
                                     replay_sha256=CHECKER, prior=prior.snapshot,
                                     prior_sha256=prior.root), f"{WORKLOAD}: witness replay refused")


def _trial_drift(field: str) -> None:
    fixture = _fixture()
    prior = _prepare(_trial(fixture))
    checker = CHECKER
    if field == "checker":
        checker = receipts.digest_bytes(b"new witness checker")
        trial = _trial(fixture, prior, checker=checker)
    elif field == "inputs":
        trial = _trial(fixture, prior, inputs=b"changed request")
    elif field == "conditions":
        trial = _trial(fixture, prior, conditions=b"other conditions")
    else:
        fixture.configuration[field] = b"other qualified fixture object"
        identity = receipts.digest_bytes(fixture.configuration[field])
        fixture.review["configuration"][field] = identity
        fixture.manifest["configuration"][field] = identity

        def update(row: dict[str, Any]) -> None:
            row["configuration"][field] = identity
            for dep in row["dependencies"]:
                row["dependencies"][dep] = receipts.digest_bytes(fixture.evidence[dep])

        for name in fixture.evidence:
            fixture.mutate_receipt(name, update, reviewed=True)
        trial = _trial(fixture, prior)
    ensure(not _prepare(trial, prior, checker=checker).reused, f"stale {field} reuse")


def _trial_access(field: str) -> None:
    trial = _trial(_fixture())
    _refused(lambda: _prepare(_alter(trial, lambda row: row["access"].update({field: True}))),
             "isolation refused")


def _observations() -> None:
    trial = _trial(_fixture())
    _refused(lambda: _prepare(replace(trial, observations=trial.observations + b" ")),
             "independent observation")
    _refused(lambda: _prepare(replace(trial, synthetic_inputs=b"")), "synthetic_inputs")
    _refused(lambda: _prepare(replace(trial, workload_conditions=b"other")), "workload_conditions")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(replay_sha256="0" * 64))),
             "evidence checker differs")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(admitted_image_sha256="0" * 64))),
             "another image")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(manifest_sha256="0" * 64))),
             "another manifest")
    _refused(lambda: _prepare(_alter(trial, lambda row: row["configuration"].update(schedule="0" * 64))),
             "trial configuration/schedule")
    _refused(lambda: _prepare(_alter(trial, lambda row: row["population"]["core"].pop())),
             "exercised population")
    _refused(lambda: _prepare(_alter(trial, lambda row: row["access"].pop("holder_secrets"))),
             "trial/access")
    _refused(lambda: _prepare(_alter(trial, lambda row: row["access"].update(holder_secrets=0))),
             "isolation refused")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(isolated_from_prior=False))),
             "isolation refused")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(synthetic_only=False))),
             "isolation refused")
    _refused(lambda: _prepare(_alter(trial, lambda row: row.update(protections_enabled=False))),
             "protections")


def _prior_binding() -> None:
    fixture = _fixture()
    prior = _prepare(_trial(fixture))
    trial = _trial(fixture, prior)
    _refused(lambda: _prepare(trial), "predecessor differs")
    for data, root in ((None, prior.root), (prior.snapshot, None), (prior.snapshot + b" ", prior.root)):
        _refused(partial(dossier.prepare, trial, replay=lambda _: True, replay_sha256=CHECKER,
                         prior=data, prior_sha256=root), "stale fixture")
    fixture.evidence[WORKLOAD] += b" "
    _refused(lambda: _prepare(trial, prior), f"receipts/{WORKLOAD}: reviewed digest differs")


def _initial(home: Path, fixture: Fixture) -> dossier.TrialResult:
    roots: list[str] = []

    def retain(root: str) -> bool:
        roots.append(root)
        return True

    result = dossier.promote(home, _trial(fixture), prior_sha256=None,
                             replay=lambda _: True, replay_sha256=CHECKER,
                             remember_proposal=retain)
    ensure(roots == [result.root] and (home / "current.json").read_bytes() == result.snapshot,
           "the caller must learn the exact pending identity before publication")
    return result


def _publication_refusals() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary).resolve()
        fixture = _fixture()
        prior = _initial(home, fixture)
        trial = _trial(fixture, prior, conditions=b"new workload")
        publish = partial(dossier.promote, home, prior_sha256=prior.root,
                          replay=lambda _: True, replay_sha256=CHECKER, remember_proposal=lambda _: True)
        _refused(lambda: publish(_alter(trial, lambda row: row["access"].update(rollback_control=True))),
                 "isolation refused")
        _refused(lambda: publish(trial, replay=lambda w: w.name != WORKLOAD), "witness replay refused")
        _refused(lambda: publish(trial, remember_proposal=lambda _: False), "proposal retention refused")
        _refused(lambda: publish(trial, prior_sha256=None), "stale fixture")
        with patch.object(os, "fsync", side_effect=OSError("interrupted synchronization")):
            try:
                publish(trial)
            except OSError as error:
                ensure("interrupted synchronization" in str(error), "refused at the wrong boundary")
            else:
                raise AssertionError("published after synchronization failed")
        ensure(dossier.recover(home, prior_sha256=prior.root, proposed_sha256=None) == prior.root,
               "refusals must leave the predecessor available")
        (home / "current.json").write_bytes(prior.snapshot[:-1])
        _refused(lambda: dossier.recover(home, prior_sha256=prior.root, proposed_sha256=None),
                 "unrecognized fixture")
        _refused(lambda: publish(trial), "stale fixture")


def _competing_promotion() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary).resolve()
        fixture = _fixture()
        prior = _initial(home, fixture)
        winner: list[str] = []
        publish = partial(dossier.promote, home, prior_sha256=prior.root,
                          replay_sha256=CHECKER, remember_proposal=lambda _: True)

        def compete(_witness: dossier.Witness) -> bool:
            if not winner:
                other = publish(_trial(fixture, prior), replay=lambda _: True)
                winner.append(other.root)
            return True

        _refused(lambda: publish(_trial(fixture, prior, inputs=b"other request"), replay=compete),
                 "predecessor changed during checking")
        ensure(dossier.recover(home, prior_sha256=prior.root, proposed_sha256=winner[0]) == winner[0],
               "a stale writer must not overwrite the new receipt")
        _refused(lambda: dossier.recover(home, prior_sha256=None, proposed_sha256=winner[0]),
                 "different predecessor")


def _cut(home: Path, when: str) -> None:
    """Child process. Stop without unwinding pending files or the publication lock."""
    fixture = _fixture()
    prior = _prepare(_trial(fixture))
    replace_path = Path.replace

    def interrupt(source: Path, target: Path) -> Never:
        if when == "after":
            replace_path(source, target)
        os._exit(91)

    def remember(root: str) -> bool:
        print(root, flush=True)
        return True

    with patch.object(Path, "replace", interrupt):
        dossier.promote(home, _trial(fixture, prior, conditions=b"new workload"),
                        prior_sha256=prior.root, replay=lambda _: True, replay_sha256=CHECKER,
                        remember_proposal=remember)


def _interruption(when: str) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary).resolve()
        fixture = _fixture()
        prior = _initial(home, fixture)
        child = subprocess.run(
            [sys.executable, "-c",
             "import sys; from pathlib import Path; from quarantine.tests.test_release_dossier import _cut; "
             "_cut(Path(sys.argv[1]), sys.argv[2])", str(home), when],
            cwd=ROOT / "tools", capture_output=True, text=True, check=False, timeout=60)
        ensure(child.returncode == 91, f"missed interruption: {child.stderr}")
        pending = child.stdout.strip()
        ensure(len(pending) == 64 and pending != prior.root, "missing or stale proposal")
        root = dossier.recover(home, prior_sha256=prior.root, proposed_sha256=pending)
        ensure(root == (prior.root if when == "before" else pending), f"wrong recovery {when} replace")
        # The surviving snapshot must actually work for the next trial.
        surviving = dossier.TrialResult((home / "current.json").read_bytes(), (), ())
        conditions = b"new workload" if when == "after" else b"fixture workload envelope"
        result = dossier.promote(home, _trial(fixture, surviving, conditions=conditions),
                                 prior_sha256=root, replay=lambda _: False, replay_sha256=CHECKER,
                                 remember_proposal=lambda _: True)
        ensure(not result.replayed, "recovered evidence was unusable")


def cases() -> list[Case]:
    return [
        Case("nonempty-structural-fixture-only", _positive),
        *(Case(f"missing-{kind}", partial(_drop_population, kind))
          for kind in ("core", "endpoint", "dma_path")),
        *(Case(f"changed-{name}", partial(_changed_configuration, name))
          for name in ("image", "checker", "schedule", "policy", "rtl", "mask", "lot")),
        Case("changed-checker-bytes", _substituted_bytes),
        Case("workload-different-lot", _workload_different_lot),
        Case("workload-disabled-protections", _workload_protection_disabled),
        Case("manifest-disabled-protections", _manifest_protection_disabled),
        Case("extra-assumption", _extra_assumption),
        Case("missing-dependency", _missing_dependency),
        Case("wrong-dependency-digest", _wrong_dependency),
        Case("missing-receipt-bytes", _missing_receipt),
        Case("substituted-receipt-bytes", _substituted_receipt),
        Case("recomputed-candidate-digest-is-not-review", _recomputed_manifest_digest),
        Case("changed-review-identity", _changed_review),
        Case("omitted-population-claim", _omitted_claim),
        Case("cyclic-dependencies", _cycle),
        Case("orphaned-claim", _orphan),
        Case("undeclared-dependency", _unknown_dependency),
        Case("duplicate-json-field", _duplicate_json),
        Case("wrong-scope", _wrong_scope),
        Case("unknown-production-flag", _unknown_field),
        Case("trial-unchanged-and-partial-reuse", _reuse),
        Case("trial-transitive-subject-drift", _rebind_subjects),
        Case("trial-fresh-observations", _observations),
        Case("trial-prior-binding", _prior_binding),
        *(Case(f"trial-drift-{field}", partial(_trial_drift, field))
          for field in ("inputs", "conditions", "checker", "image", "schedule", "lot")),
        *(Case(f"trial-deny-{field}", partial(_trial_access, field))
          for field in ("holder_secrets", "active_grants", "production_outputs", "rollback_control")),
        Case("trial-publication-refusals", _publication_refusals),
        Case("trial-competing-promotion", _competing_promotion),
        *(Case(f"trial-interrupted-{when}-replace", partial(_interruption, when))
          for when in ("before", "after")),
    ]
