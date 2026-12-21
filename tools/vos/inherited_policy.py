# SPDX-License-Identifier: Apache-2.0
"""Finite [inherited-access decision](../../docs/implementation/contracts/inherited-policy.md).

The prior reviewer and trusted path supply independent authenticated inputs.
The host model assumes complete behavior and key inventories and atomic replacement
of the protected head. It never unwraps a key or admits an image.
"""

from dataclasses import dataclass, replace
from enum import Enum, auto


class SealedError(ValueError):
    """The transition grants no access to inherited data or equivalent keys."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise SealedError(reason)


def _names(*values: str) -> None:
    _require(all(isinstance(v, str) and v.strip() for v in values), "missing identity")


def _natural(value: int) -> None:
    _require(type(value) is int and value >= 0, "invalid counter")


class Route(Enum):
    INSTALL = auto()
    ROLLBACK = auto()
    MAINTENANCE = auto()
    RECOVERY = auto()
    IMPORT = auto()


@dataclass(frozen=True)
class Image:
    generation: str
    model: str
    checker: str
    checks: frozenset[str]

    def __post_init__(self) -> None:
        _names(self.generation, self.model, self.checker, *self.checks)
        _require(isinstance(self.checks, frozenset) and bool(self.checks), "missing checks")


@dataclass(frozen=True)
class Asset:
    name: str
    lineage: str
    snapshot: str

    def __post_init__(self) -> None:
        _names(self.name, self.lineage, self.snapshot)


@dataclass(frozen=True)
class Use:
    """One correlated behavior. Authorization never takes a product of field sets."""

    grantee: str
    interface: str
    recipient: str
    value: str
    effect: str
    observation: str

    def __post_init__(self) -> None:
        _names(self.grantee, self.interface, self.recipient, self.value,
               self.effect, self.observation)


@dataclass(frozen=True)
class Policy:
    """Meaning in the holder's fixed observation vocabulary."""

    version: str
    semantics: str
    permitted: frozenset[Use]
    required: frozenset[Use]
    lifetime: int
    holder_can_change: bool

    def __post_init__(self) -> None:
        _names(self.version, self.semantics)
        _natural(self.lifetime)
        _require(isinstance(self.permitted, frozenset) and isinstance(self.required, frozenset)
                 and bool(self.required) and self.required <= self.permitted
                 and all(isinstance(u, Use) for u in self.permitted)
                 and type(self.holder_can_change) is bool, "invalid policy")


@dataclass(frozen=True)
class Binding:
    asset: Asset
    exposed_by: frozenset[str]
    policy: Policy | None
    spent: int = 0

    def __post_init__(self) -> None:
        _natural(self.spent)
        _require(isinstance(self.exposed_by, frozenset) and bool(self.exposed_by),
                 "missing access paths")
        _names(*self.exposed_by)
        _require(self.policy is None or self.spent <= self.policy.lifetime,
                 "spending exceeds lifetime")


@dataclass(frozen=True)
class Claim:
    asset: Asset
    successor: Policy
    reachable: frozenset[Use]

    def __post_init__(self) -> None:
        _require(isinstance(self.reachable, frozenset)
                 and all(isinstance(u, Use) for u in self.reachable), "invalid reachable set")


@dataclass(frozen=True)
class Request:
    route: Route
    target: Image
    roots: frozenset[str]
    claims: frozenset[Claim]

    def __post_init__(self) -> None:
        _require(isinstance(self.route, Route) and isinstance(self.roots, frozenset)
                 and bool(self.roots) and isinstance(self.claims, frozenset)
                 and len({c.asset for c in self.claims}) == len(self.claims), "invalid request")
        _names(*self.roots)


@dataclass(frozen=True)
class Head:
    epoch: int
    image: Image
    bindings: frozenset[Binding]
    links: frozenset[tuple[str, str]]
    active: frozenset[tuple[Asset, Use]] = frozenset()
    observations: frozenset[tuple[str, str]] = frozenset()

    def __post_init__(self) -> None:
        _natural(self.epoch)
        _require(isinstance(self.bindings, frozenset) and isinstance(self.links, frozenset)
                 and isinstance(self.active, frozenset) and isinstance(self.observations, frozenset)
                 and len({b.asset for b in self.bindings}) == len(self.bindings), "invalid head")
        for source, sink in self.links:
            _names(source, sink)

    def exposed(self, roots: frozenset[str]) -> frozenset[Asset]:
        """Follow the prior inventory, including shared keys, aliases and oracle edges."""
        reached = set(roots)
        frontier = list(roots)
        while frontier:
            here = frontier.pop()
            for source, sink in self.links:
                if source == here and sink not in reached:
                    reached.add(sink)
                    frontier.append(sink)
        assets = frozenset(b.asset for b in self.bindings if reached & b.exposed_by)
        covered = {node for b in self.bindings for node in b.exposed_by}
        while True:
            more = {source for source, sink in self.links if sink in covered} - covered
            if not more:
                break
            covered.update(more)
        _require(bool(assets) and reached <= covered, "unresolved authority")
        return assets


@dataclass(frozen=True)
class Review:
    """The prior checker authenticates this whole statement, including completeness."""

    prior: Head
    request: Request
    observations: frozenset[tuple[str, str]]
    reviewer: Image
    authenticated: bool


@dataclass(frozen=True)
class Migration:
    """One prior trusted-path act over the exact meanings shown to the holder."""

    epoch: int
    issuer: Image
    target: Image
    route: Route
    asset: Asset
    before: Policy
    after: Policy
    displayed_additions: frozenset[Use]
    authenticated: bool


def decide(prior: Head, request: Request, review: Review,
           act: Migration | None = None) -> Head:
    """Construct the complete proposed head. Publication remains a separate operation."""
    _require(review.authenticated is True and review.prior == prior
             and review.reviewer == prior.image and review.request == request,
             "missing prior review")
    _require(prior.image.checks <= request.target.checks, "weakened checker")
    claims = {c.asset: c for c in request.claims}
    _require(claims.keys() == prior.exposed(request.roots), "incomplete shared authority")
    relation = dict(review.observations)
    observed = {u.observation for c in request.claims for u in c.reachable}
    _require(isinstance(review.observations, frozenset)
             and len(relation) == len(review.observations) and relation.keys() == observed,
             "ambiguous or incomplete observation relation")
    active: set[tuple[Asset, Use]] = set()
    bindings: set[Binding] = set()
    for binding in prior.bindings:
        asset = binding.asset
        if asset not in claims:
            bindings.add(binding)
            continue
        current = binding.policy
        if current is None:
            raise SealedError("missing policy provenance")
        claim = claims[asset]
        policy = claim.successor
        if current != policy:
            expected = Migration(prior.epoch, prior.image, request.target, request.route, asset,
                                 current, policy, policy.permitted - current.permitted, True)
            _require(current.holder_can_change and prior.image.generation != request.target.generation
                     and act is not None and act.authenticated is True
                     and type(act.epoch) is int and act == expected, "missing prior authorization")
            act = None
        normalized = {replace(use, observation=relation[use.observation]) for use in claim.reachable}
        _require(policy.required <= normalized <= policy.permitted, "behavior outside policy")
        _require(binding.spent < policy.lifetime, "lifetime exhausted")
        active.update((asset, use) for use in claim.reachable)
        bindings.add(replace(binding, policy=policy))
    _require(act is None, "unused migration")
    return Head(prior.epoch + 1, request.target, frozenset(bindings), prior.links,
                frozenset(active), review.observations)


class Vault:
    """A single writer with a protected atomic head. Staged decisions give no access."""

    def __init__(self, prior: Head) -> None:
        _require(not prior.active and not prior.observations, "initial access must be sealed")
        self._head = prior
        self._pending: tuple[Head, Head] | None = None

    @property
    def head(self) -> Head:
        return self._head

    def stage(self, request: Request, review: Review, act: Migration | None = None) -> None:
        _require(self._pending is None, "concurrent proposal")
        prior = self.head
        self._pending = (prior, decide(prior, request, review, act))

    def publish(self) -> None:
        if self._pending is None:
            raise SealedError("no staged proposal")
        prior, successor = self._pending
        self._pending = None
        _require(prior == self.head, "prior binding changed")
        self._head = successor

    def recover(self, stored: Head) -> None:
        self._pending = None
        _require(stored == self.head, "stale or incomplete recovery")

    def use(self, epoch: int, image: Image, asset: Asset, behavior: Use) -> None:
        """One protected effect debits one unit atomically against the current lineage."""
        head = self.head
        _natural(epoch)
        _require(epoch == head.epoch and image == head.image
                 and (asset, behavior) in head.active, "sealed path")
        binding = next((b for b in head.bindings if b.asset == asset), None)
        if binding is None or binding.policy is None or binding.spent >= binding.policy.lifetime:
            raise SealedError("lifetime exhausted")
        canonical = replace(behavior, observation=dict(head.observations)[behavior.observation])
        _require(canonical in binding.policy.permitted, "sealed meaning")
        updated = replace(binding, spent=binding.spent + 1)
        self._head = replace(head, bindings=(head.bindings - {binding}) | {updated})
