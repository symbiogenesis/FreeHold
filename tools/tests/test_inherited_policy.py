# SPDX-License-Identifier: Apache-2.0
"""Controls for the [finite policy decision](../vos/inherited_policy.py#decide)."""

from collections.abc import Callable
from dataclasses import replace
from functools import partial
from itertools import combinations, product

from tests.harness import Case, ensure
from vos.inherited_policy import (
    Asset,
    Binding,
    Claim,
    Head,
    Image,
    Migration,
    Policy,
    Request,
    Review,
    Route,
    SealedError,
    Use,
    Vault,
    decide,
)

OLD = Image("old", "model-1", "checker-1", frozenset({"consent", "fresh"}))
NEW = Image("new", "model-2", "checker-2", OLD.checks | {"bounds"})
DOC = Asset("notes", "private", "edit-7")
MAIL = Asset("mail", "inbox", "mail-5")
READ = Use("viewer", "present", "owner", "pixels", "display", "frame")
SEND = replace(READ, recipient="printer", value="raster", effect="print")
PIN = Policy("1", "local", frozenset({READ}), frozenset({READ}), 3, True)
WIDE = replace(PIN, version="2", semantics="printable", permitted=PIN.permitted | {SEND})
NOTES = Binding(DOC, frozenset({"direct", "reader"}), PIN)
MESSAGES = Binding(MAIL, frozenset({"derived"}), PIN)
INITIAL = Head(4, OLD, frozenset({NOTES, MESSAGES}), frozenset({
    ("shared", "reader"), ("shared", "alias"), ("alias", "oracle"),
    ("oracle", "alias"), ("oracle", "derived")}))
LOCAL = Claim(DOC, PIN, PIN.permitted)
BOTH = Claim(DOC, WIDE, WIDE.permitted)
OTHER = Claim(MAIL, PIN, PIN.permitted)
BASE = Request(Route.INSTALL, NEW, frozenset({"direct"}), frozenset({LOCAL}))
PRINT = replace(BASE, claims=frozenset({BOTH}))


def _review(prior: Head, request: Request) -> Review:
    pairs = frozenset((u.observation, u.observation) for c in request.claims for u in c.reachable)
    return Review(prior, request, pairs, prior.image, True)


def _act(prior: Head, request: Request, before: Policy, after: Policy) -> Migration:
    return Migration(prior.epoch, prior.image, request.target, request.route, DOC, before, after,
                     after.permitted - before.permitted, True)


def _reject(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except SealedError as problem:
        ensure(str(problem) == reason, f"expected {reason}, received {problem}")
    else:
        raise AssertionError(f"missing refusal for {reason}")


def _upgrade_routes() -> None:
    for route in Route:
        vault = Vault(INITIAL)
        req = replace(BASE, route=route)
        vault.stage(req, _review(INITIAL, req))
        _reject(partial(vault.use, 5, NEW, DOC, READ), "sealed path")
        vault.publish()
        vault.use(5, NEW, DOC, READ)
        ensure(replace(NOTES, spent=1) in vault.head.bindings, "missing useful access")
        _reject(partial(vault.use, 5, NEW, DOC, SEND), "sealed path")
        for changed in (replace(READ, recipient="remote"), replace(READ, value="original"),
                        replace(READ, effect="export"), replace(READ, observation="timing"),
                        replace(READ, grantee="logger"), replace(READ, interface="print")):
            bad = replace(req, claims=frozenset({replace(LOCAL, reachable=PIN.permitted | {changed})}))
            _reject(partial(decide, INITIAL, bad, _review(INITIAL, bad)), "behavior outside policy")


def _correlation() -> None:
    # Each coordinate may occur legitimately. Only complete rows confer permission.
    prior = replace(INITIAL, bindings=frozenset({replace(NOTES, policy=WIDE)}))
    population = [replace(READ, recipient=r, value=v, effect=e) for r, v, e in
                  product(("owner", "printer"), ("pixels", "raster"), ("display", "print"))]
    for k in range(len(population) + 1):
        for subset in combinations(population, k):
            req = replace(BASE, claims=frozenset({replace(BOTH, reachable=frozenset(subset))}))
            expected = READ in subset and all(u in (READ, SEND) for u in subset)
            try:
                result = decide(prior, req, _review(prior, req))
            except SealedError as problem:
                ensure(not expected and str(problem) == "behavior outside policy",
                       f"unexpected refusal on {subset}")
            else:
                ensure(expected and result.active == frozenset((DOC, u) for u in subset),
                       f"changed authorized relation on {subset}")


def _shared() -> None:
    shared = replace(BASE, roots=frozenset({"shared"}), claims=frozenset({LOCAL, OTHER}))
    _reject(lambda: decide(INITIAL, BASE, _review(INITIAL, shared)), "missing prior review")
    incomplete = replace(shared, claims=BASE.claims)
    _reject(partial(decide, INITIAL, incomplete, _review(INITIAL, incomplete)), "incomplete shared authority")
    legacy = replace(INITIAL, bindings=frozenset({NOTES, replace(MESSAGES, policy=None)}))
    _reject(lambda: decide(legacy, shared, _review(legacy, shared)), "missing policy provenance")
    isolated = decide(legacy, BASE, _review(legacy, BASE))
    ensure(isolated.active == {(DOC, READ)}, "isolated access opened legacy data")
    vault = Vault(INITIAL)
    vault.stage(shared, _review(INITIAL, shared))
    vault.publish()
    vault.use(5, NEW, MAIL, READ)
    vault.use(5, NEW, DOC, READ)
    unknown = replace(shared, roots=shared.roots | {"unknown"})
    _reject(lambda: decide(INITIAL, unknown, _review(INITIAL, unknown)), "unresolved authority")
    renamed = replace(OTHER, asset=replace(MAIL, lineage="other"))
    swapped = replace(shared, claims=frozenset({LOCAL, renamed}))
    _reject(lambda: decide(INITIAL, swapped, _review(INITIAL, swapped)),
            "incomplete shared authority")


def _review_boundary() -> None:
    review = _review(INITIAL, BASE)
    for invalid in (replace(review, authenticated=False), replace(review, reviewer=NEW),
                    replace(review, prior=replace(INITIAL, epoch=3))):
        _reject(partial(decide, INITIAL, BASE, invalid), "missing prior review")
    for target in (replace(NEW, checker="different"), replace(NEW, model="changed")):
        _reject(partial(decide, INITIAL, replace(BASE, target=target), review), "missing prior review")
    weak = replace(BASE, target=replace(NEW, checks=frozenset({"consent"})))
    _reject(lambda: decide(INITIAL, weak, _review(INITIAL, weak)), "weakened checker")
    raw = replace(READ, observation="slot-0")
    req = replace(BASE, claims=frozenset({replace(LOCAL, reachable=frozenset({raw}))}))
    translated = replace(_review(INITIAL, req), observations=frozenset({("slot-0", "frame")}))
    vault = Vault(INITIAL)
    vault.stage(req, translated)
    vault.publish()
    vault.use(5, NEW, DOC, raw)
    _reject(lambda: decide(INITIAL, req, _review(INITIAL, req)), "behavior outside policy")
    for mapping in (frozenset(), translated.observations | {("slot-0", "silence")}):
        _reject(partial(decide, INITIAL, req, replace(translated, observations=mapping)),
                "ambiguous or incomplete observation relation")


def _migration() -> None:
    review = _review(INITIAL, PRINT)
    act = _act(INITIAL, PRINT, PIN, WIDE)
    for invalid in (None, replace(act, issuer=NEW), replace(act, target=OLD),
                    replace(act, authenticated=False), replace(act, epoch=3),
                    replace(act, route=Route.IMPORT), replace(act, asset=MAIL),
                    replace(act, asset=replace(DOC, lineage="unrelated")),
                    replace(act, asset=replace(DOC, snapshot="edit-6")),
                    replace(act, before=replace(PIN, semantics="foreign")),
                    replace(act, after=replace(WIDE, lifetime=5)),
                    replace(act, displayed_additions=frozenset())):
        _reject(partial(decide, INITIAL, PRINT, review, invalid), "missing prior authorization")
    self_grant = replace(PRINT, target=OLD)
    _reject(lambda: decide(INITIAL, self_grant, _review(INITIAL, self_grant),
                           _act(INITIAL, self_grant, PIN, WIDE)), "missing prior authorization")
    locked = replace(PIN, holder_can_change=False)
    fixed = replace(INITIAL, bindings=frozenset({replace(NOTES, policy=locked)}))
    _reject(lambda: decide(fixed, PRINT, _review(fixed, PRINT), _act(fixed, PRINT, locked, WIDE)),
            "missing prior authorization")
    both = replace(PRINT, roots=frozenset({"shared"}),
                   claims=frozenset({BOTH, replace(BOTH, asset=MAIL)}))
    _reject(lambda: decide(INITIAL, both, _review(INITIAL, both), act), "missing prior authorization")


def _cuts() -> None:
    review = _review(INITIAL, PRINT)
    act = _act(INITIAL, PRINT, PIN, WIDE)
    published = Head(5, NEW, frozenset({replace(NOTES, policy=WIDE), MESSAGES}), INITIAL.links,
                     frozenset({(DOC, READ), (DOC, SEND)}), frozenset({("frame", "frame")}))
    for cut in range(4):
        vault = Vault(INITIAL)
        if cut >= 1:
            vault.stage(PRINT, review, act)
            _reject(partial(vault.use, 5, NEW, DOC, SEND), "sealed path")
            _reject(partial(vault.stage, BASE, _review(INITIAL, BASE)), "concurrent proposal")
        if cut >= 2:
            vault.publish()
        if cut >= 3:
            vault.use(5, NEW, DOC, SEND)
        expected = INITIAL if cut < 2 else published
        if cut == 3:
            expected = replace(published, bindings=frozenset({
                replace(NOTES, policy=WIDE, spent=1), MESSAGES}))
        vault.recover(expected)
        _reject(vault.publish, "no staged proposal")
        if cut < 2:
            _reject(partial(vault.use, 5, NEW, DOC, SEND), "sealed path")
            vault.stage(PRINT, review, act)
            vault.publish()
        _reject(partial(vault.stage, PRINT, review, act), "missing prior review")
        _reject(partial(vault.recover, INITIAL), "stale or incomplete recovery")
        _reject(partial(vault.recover, replace(vault.head, bindings=INITIAL.bindings)),
                "stale or incomplete recovery")
        vault.use(5, NEW, DOC, SEND)


def _narrow_and_rollback() -> None:
    vault = Vault(INITIAL)
    act = _act(INITIAL, PRINT, PIN, WIDE)
    vault.stage(PRINT, _review(INITIAL, PRINT), act)
    vault.publish()
    earlier = vault.head
    next_image = replace(NEW, generation="narrow")
    narrow = replace(BASE, target=next_image)
    vault.stage(narrow, _review(earlier, narrow), _act(earlier, narrow, WIDE, PIN))
    vault.use(5, NEW, DOC, SEND)
    _reject(vault.publish, "prior binding changed")
    vault.stage(narrow, _review(vault.head, narrow), _act(vault.head, narrow, WIDE, PIN))
    vault.publish()
    _reject(lambda: vault.use(5, NEW, DOC, SEND), "sealed path")
    _reject(lambda: vault.use(6, next_image, DOC, SEND), "sealed path")
    _reject(lambda: vault.recover(earlier), "stale or incomplete recovery")
    for route in Route:
        req = replace(PRINT, route=route)
        for prior_act in (act, None):
            _reject(partial(vault.stage, req, _review(vault.head, req), prior_act),
                    "missing prior authorization")
    vault.use(6, next_image, DOC, READ)
    recovery = replace(BASE, route=Route.RECOVERY)
    vault.stage(recovery, _review(vault.head, recovery))
    vault.publish()
    vault.use(7, NEW, DOC, READ)
    _reject(lambda: vault.use(7, NEW, DOC, SEND), "sealed path")
    _reject(lambda: vault.use(7, NEW, DOC, READ), "lifetime exhausted")
    _reject(lambda: vault.stage(BASE, _review(vault.head, BASE)), "lifetime exhausted")


def cases() -> list[Case]:
    return [Case("working-access-every-route", _upgrade_routes),
            Case("exhaustive-correlated-behaviors", _correlation),
            Case("transitive-shared-key", _shared),
            Case("prior-evidence", _review_boundary),
            Case("bounded-migration", _migration),
            Case("publication-cuts", _cuts),
            Case("narrowing-and-recovery", _narrow_and_rollback)]
