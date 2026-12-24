# SPDX-License-Identifier: Apache-2.0
"""Q34i's desktop placement and supplemental-pool accounting reference.

Inputs are composition declarations, not measurements or native admission
certificates. No input defaults supply missing resident bytes. A manifest's
isolation bit and the holder's declaration are combined by OR; clearing either
cannot override the other. All returned objects are immutable.
"""

import hashlib
import re
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

GB = 1_000_000_000


class CompositionError(ValueError):
    """A composition declaration fails a desktop admission predicate."""


@dataclass(frozen=True)
class DesktopPolicy:
    first_class_floor_bytes: int
    second_class_floor_bytes: int
    general_pool_floor_bytes: int
    exclusivity_ceiling: Fraction
    owner_sha256: str


def policy_from_text(text: str) -> DesktopPolicy:
    """Read only supported normative shapes; missing/ambiguous shapes refuse.

    The first-class floor is the pessimistic payload end of R-15-173a's
    ungraded band, as R-18-004b requires. Decimal GB remains the owner's unit.
    This reader has no fallback policy and never silently accepts a rewording.
    """
    entries: list[str] = []
    for rid in ("R-15-173a", "R-18-004a", "R-18-004b"):
        matches = list(
            re.finditer(rf"^\*\*{re.escape(rid)}\*\* (?:IS|MUST): .+$", text, re.MULTILINE)
        )
        if len(matches) != 1:
            raise CompositionError(f"policy owner: missing or ambiguous {rid}")
        entries.append(matches[0].group(0))

    def unique(pattern: str, entry: str, field: str) -> str:
        values = list(re.finditer(pattern, entry))
        if len(values) != 1:
            raise CompositionError(f"policy owner: unsupported or ambiguous {field}")
        value = values[0].group(1)
        if not isinstance(value, str):
            raise CompositionError(f"policy owner: unsupported capture for {field}")
        return value

    def payload_bytes(number: str) -> int:
        value = Fraction(number) * GB
        if value <= 0 or value.denominator != 1:
            raise CompositionError("policy owner: nonintegral or nonpositive payload")
        return int(value)

    number = r"[0-9]+(?:\.[0-9]+)?"
    band = unique(
        rf"single planar tier at order ({number}–{number}) GB",
        entries[0],
        "first-class ungraded band",
    )
    lower, upper = band.split("–")
    first_class_bytes = payload_bytes(lower)
    if first_class_bytes > payload_bytes(upper):
        raise CompositionError("policy owner: reversed first-class band")
    if (
        "pessimistic end of R-15-173a's ungraded-branch budget stated as **payload**"
        not in entries[2]
    ):
        raise CompositionError("policy owner: first-class floor no longer binds its source")
    second_class_bytes = payload_bytes(
        unique(
            rf"usable second-class capacity of at least ({number}) GB of payload",
            entries[2],
            "second-class payload floor",
        )
    )
    general_pool_bytes = payload_bytes(
        unique(
            rf"its second-class pool at least ({number}) GB of payload",
            entries[1],
            "general pool payload floor",
        )
    )
    exclusivity_ceiling = (
        Fraction(
            unique(
                rf"each class's declared τ \([^)]*\) at most ({number})%",
                entries[2],
                "exclusivity ceiling",
            )
        )
        / 100
    )
    if not 0 <= exclusivity_ceiling <= 1:
        raise CompositionError("policy owner: exclusivity outside [0,1]")
    digest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
    return DesktopPolicy(
        first_class_bytes, second_class_bytes, general_pool_bytes, exclusivity_ceiling, digest
    )


def read_policy() -> DesktopPolicy:
    """Fresh normative operands from this module's own assigned checkout."""
    owner = Path(__file__).resolve().parents[2] / "docs/requirements-register.md"
    try:
        return policy_from_text(owner.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise CompositionError(f"cannot read desktop policy owner: {exc}") from exc


def _require_identifier(value: str, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise CompositionError(f"{field}: nonempty identifier required")


def _require_nat(value: int, field: str, *, positive: bool = False) -> None:
    if type(value) is not int or value < int(positive):
        raise CompositionError(
            f"{field}: {'positive' if positive else 'nonnegative'} integer required"
        )


@dataclass(frozen=True)
class Application:
    id: str
    profile: str
    members: tuple[str, ...]
    manifest_isolated: bool = False
    holder_isolated: bool = False
    labels_served: int = 1
    owes_deadline: bool = False
    holds_platform_secret: bool = False
    device_authority: bool = False
    fixed_kind: str | None = None
    browser_origin: bool = False

    @property
    def isolated(self) -> bool:
        return self.manifest_isolated or self.holder_isolated

    @property
    def fixed(self) -> bool:
        return (
            self.labels_served >= 2
            or self.owes_deadline
            or self.holds_platform_secret
            or self.device_authority
            or self.fixed_kind is not None
        )


@dataclass(frozen=True)
class PoolExtent:
    base: int
    payload_bytes: int


@dataclass(frozen=True)
class Reservation:
    core: int
    start: int
    width: int
    period: int


@dataclass(frozen=True)
class Domain:
    id: str
    profile: str
    label: str
    isolated_app: str | None
    members: tuple[str, ...]
    session_manager: str
    first_pool: PoolExtent
    second_pool: PoolExtent
    reservations: tuple[Reservation, ...]


@dataclass(frozen=True)
class Endpoint:
    source: str
    target: str
    kind: str
    carries_back: bool = False
    capability_slot: bool = False


@dataclass(frozen=True)
class Composition:
    applications: tuple[Application, ...]
    domains: tuple[Domain, ...]
    edges: tuple[Endpoint, ...]
    fixed_members: tuple[str, ...] = ()


def _require_unique_identifiers(values: tuple[str, ...], field: str) -> None:
    for value in values:
        _require_identifier(value, field)
    if len(set(values)) != len(values):
        raise CompositionError(f"{field}: duplicate identity")


def _pools_overlap(left: PoolExtent, right: PoolExtent) -> bool:
    return (
        left.base < right.base + right.payload_bytes and right.base < left.base + left.payload_bytes
    )


def _validate_placement(composition: Composition, policy: DesktopPolicy) -> None:
    """Refuse wrong placement, cross-domain edges or overlapping envelopes.

    Every application's compartments share its manifest; an isolated application
    may therefore have several compartments without admitting another manifest.
    Session managers are enumerated domain compartments. Fixed-tier members are
    explicit and kept outside every elastic domain.
    """
    application_keys = {(app.profile, app.id) for app in composition.applications}
    if len(application_keys) != len(composition.applications):
        raise CompositionError("applications: duplicate identity within profile")
    _require_unique_identifiers(tuple(domain.id for domain in composition.domains), "domains")
    _require_unique_identifiers(
        tuple(domain.label for domain in composition.domains), "domain labels"
    )
    _require_unique_identifiers(composition.fixed_members, "fixed members")
    app_by_member: dict[str, Application] = {}
    for app in composition.applications:
        _require_identifier(app.id, "application")
        _require_identifier(app.profile, "profile")
        _require_unique_identifiers(app.members, "application members")
        if not app.members:
            raise CompositionError("application has no compartments")
        _require_nat(app.labels_served, "labels served", positive=True)
        for flag in (
            app.manifest_isolated,
            app.holder_isolated,
            app.owes_deadline,
            app.holds_platform_secret,
            app.device_authority,
            app.browser_origin,
        ):
            if type(flag) is not bool:
                raise CompositionError("manifest flag: boolean required")
        if app.fixed_kind is not None:
            _require_identifier(app.fixed_kind, "fixed kind")
        for member in app.members:
            if member in app_by_member:
                raise CompositionError("compartment belongs to two manifests")
            app_by_member[member] = app
    if any(member not in app_by_member for member in composition.fixed_members):
        raise CompositionError("unknown fixed member")
    domain_by_member: dict[str, Domain] = {}
    general_by_profile: dict[str, Domain] = {}
    isolated_by_app: dict[tuple[str, str], Domain] = {}
    session_managers: set[str] = set()
    for domain in composition.domains:
        _require_identifier(domain.profile, "domain profile")
        _require_unique_identifiers(domain.members, "domain members")
        _require_identifier(domain.session_manager, "session manager")
        if domain.session_manager not in domain.members:
            raise CompositionError("session manager outside domain")
        if domain.session_manager in session_managers:
            raise CompositionError("session manager shared across domains")
        session_managers.add(domain.session_manager)
        if domain.isolated_app is None:
            if domain.profile in general_by_profile:
                raise CompositionError("two general domains for one profile")
            general_by_profile[domain.profile] = domain
            if domain.second_pool.payload_bytes < policy.general_pool_floor_bytes:
                raise CompositionError("general second-class pool below floor")
        else:
            _require_identifier(domain.isolated_app, "isolated application")
            key = (domain.profile, domain.isolated_app)
            if key in isolated_by_app:
                raise CompositionError("two isolated domains for one application")
            isolated_by_app[key] = domain
        for pool in (domain.first_pool, domain.second_pool):
            _require_nat(pool.base, "pool base")
            _require_nat(pool.payload_bytes, "pool payload", positive=True)
        if _pools_overlap(domain.first_pool, domain.second_pool):
            raise CompositionError("memory-class extents overlap")
        if not domain.reservations:
            raise CompositionError("domain has no fixed reservation")
        if len(set(domain.reservations)) != len(domain.reservations):
            raise CompositionError("duplicate domain reservation")
        for reservation in domain.reservations:
            _require_nat(reservation.core, "reservation core")
            _require_nat(reservation.start, "reservation start")
            _require_nat(reservation.width, "reservation width", positive=True)
            _require_nat(reservation.period, "reservation period", positive=True)
            if reservation.start + reservation.width > reservation.period:
                raise CompositionError("reservation crosses frame boundary")
        for member in domain.members:
            if member not in app_by_member:
                raise CompositionError("unknown domain compartment")
            if member in domain_by_member or member in composition.fixed_members:
                raise CompositionError("compartment placed more than once")
            app = app_by_member[member]
            if app.fixed or app.browser_origin:
                raise CompositionError("fixed-tier shape or browser origin in desktop domain")
            if app.profile != domain.profile:
                raise CompositionError("application in another profile")
            if app.isolated and domain.isolated_app != app.id:
                raise CompositionError("declared-isolated application in wrong domain")
            if not app.isolated and domain.isolated_app is not None:
                raise CompositionError("ordinary application in isolated domain")
            if domain.isolated_app is not None and app.id != domain.isolated_app:
                raise CompositionError("second manifest in isolated domain")
            domain_by_member[member] = domain
    profiles = {app.profile for app in composition.applications} | {
        domain.profile for domain in composition.domains
    }
    if set(general_by_profile) != profiles:
        raise CompositionError("profile lacks its one general domain")
    expected_isolated = {
        (app.profile, app.id)
        for app in composition.applications
        if app.isolated and not app.fixed and not app.browser_origin
    }
    if set(isolated_by_app) != expected_isolated:
        raise CompositionError("missing or surplus isolated domain")
    for app in composition.applications:
        for member in app.members:
            if app.fixed:
                if member not in composition.fixed_members:
                    raise CompositionError("fixed-tier shape lacks fixed placement")
            elif app.browser_origin:
                if member not in composition.fixed_members:
                    raise CompositionError("browser origin lacks separate non-desktop placement")
            elif member not in domain_by_member:
                raise CompositionError("installed application lacks domain placement")
    for domain_index, domain in enumerate(composition.domains):
        for other_domain in composition.domains[domain_index + 1 :]:
            for pool in (domain.first_pool, domain.second_pool):
                for other_pool in (other_domain.first_pool, other_domain.second_pool):
                    if _pools_overlap(pool, other_pool):
                        raise CompositionError("pools shared across domains")
        for reservation_index, reservation in enumerate(domain.reservations):
            for other_index in range(domain_index, len(composition.domains)):
                other_domain = composition.domains[other_index]
                for other_reservation_index, other_reservation in enumerate(
                    other_domain.reservations
                ):
                    if domain_index == other_index and reservation_index >= other_reservation_index:
                        continue
                    if reservation.core == other_reservation.core:
                        if reservation.period != other_reservation.period:
                            raise CompositionError("shared core has inconsistent frame period")
                        if (
                            reservation.start < other_reservation.start + other_reservation.width
                            and other_reservation.start < reservation.start + reservation.width
                        ):
                            raise CompositionError("domain reservations overlap on core")
    request_pairs: set[tuple[str, str]] = set()
    for edge in composition.edges:
        _require_identifier(edge.source, "endpoint source")
        _require_identifier(edge.target, "endpoint target")
        _require_identifier(edge.kind, "endpoint kind")
        if type(edge.carries_back) is not bool or type(edge.capability_slot) is not bool:
            raise CompositionError("endpoint flag: boolean required")
        if edge.source not in app_by_member or edge.target not in app_by_member:
            raise CompositionError("unknown endpoint member")
        source_domain = domain_by_member.get(edge.source)
        target_domain = domain_by_member.get(edge.target)
        if source_domain is None or target_domain is None or source_domain.id == target_domain.id:
            continue
        is_session_request = (
            source_domain.isolated_app is None
            and target_domain.isolated_app is not None
            and source_domain.profile == target_domain.profile
            and edge.source == source_domain.session_manager
            and edge.target == target_domain.session_manager
            and edge.kind == "session_requests"
            and not edge.carries_back
            and not edge.capability_slot
        )
        if not is_session_request:
            raise CompositionError("forbidden edge between desktop domains")
        pair = (source_domain.id, target_domain.id)
        if pair in request_pairs:
            raise CompositionError("duplicate session-manager endpoint")
        request_pairs.add(pair)
    required_pairs = {
        (general_by_profile[domain.profile].id, domain.id)
        for domain in composition.domains
        if domain.isolated_app is not None
    }
    if request_pairs != required_pairs:
        raise CompositionError("missing one-way session-manager endpoint")


def admit(composition: Composition) -> None:
    """Check desktop placement against freshly read register policy operands."""
    _validate_placement(composition, read_policy())


def compose(
    applications: tuple[Application, ...],
    envelopes: tuple[Domain, ...],
    edges: tuple[Endpoint, ...],
    fixed_members: tuple[str, ...] = (),
) -> Composition:
    """Bind manifests to supplied empty envelopes; refuse a missing declaration.

    Envelope labels, extents and reservations come from the static composition.
    No runtime placement or generated memory capacity is introduced here.
    """
    domains = []
    for envelope in envelopes:
        if envelope.members:
            raise CompositionError("compose requires empty envelope member lists")
        members = tuple(
            member
            for app in applications
            if app.profile == envelope.profile
            and not app.fixed
            and not app.browser_origin
            and (
                (app.isolated and app.id == envelope.isolated_app)
                or (not app.isolated and envelope.isolated_app is None)
            )
            for member in app.members
        )
        domains.append(
            Domain(
                envelope.id,
                envelope.profile,
                envelope.label,
                envelope.isolated_app,
                members,
                envelope.session_manager,
                envelope.first_pool,
                envelope.second_pool,
                envelope.reservations,
            )
        )
    result = Composition(applications, tuple(domains), edges, fixed_members)
    admit(result)
    return result


@dataclass(frozen=True)
class ClassSupply:
    payload_bytes: int
    exclusivity: Fraction


@dataclass(frozen=True)
class RosterDemand:
    # Complete roster demand outside all desktop domain extents. The caller
    # includes code, contexts, metadata, managers, quarantine and service heaps.
    first_outside_pool_bytes: int
    second_outside_pool_bytes: int
    first_supply: ClassSupply
    second_supply: ClassSupply


@dataclass(frozen=True)
class CapacityComparison:
    demand_bytes: int
    usable_payload_bytes: int
    exclusivity: Fraction
    available_bytes: Fraction
    headroom_bytes: Fraction
    meets_floor: bool
    fits: bool


@dataclass(frozen=True)
class PoolPrice:
    first: CapacityComparison
    second: CapacityComparison
    isolated_first_bytes: int
    isolated_second_bytes: int
    general_second_bytes: int
    policy_owner_sha256: str


def price_pools(
    composition: Composition,
    demand: RosterDemand,
    baseline_general: tuple[tuple[str, PoolExtent, PoolExtent], ...],
) -> PoolPrice:
    """Compare declared roster residency with R-18-004b's per-class budget.

    The baseline is the preceding general-domain pool declaration. Both extents
    must remain exactly unchanged, preventing a pool split from taking its bytes.
    This computes two capacity and exclusivity comparisons only. It supplies no
    bandwidth, area, yield, cost, supply qualification or roster truth claim.
    """
    policy = read_policy()
    _validate_placement(composition, policy)
    _require_nat(demand.first_outside_pool_bytes, "first-class outside-pool demand")
    _require_nat(demand.second_outside_pool_bytes, "second-class outside-pool demand")
    general_pools = tuple(
        (domain.id, domain.first_pool, domain.second_pool)
        for domain in composition.domains
        if domain.isolated_app is None
    )
    if len({row[0] for row in baseline_general}) != len(baseline_general):
        raise CompositionError("duplicate general baseline")
    if set(general_pools) != set(baseline_general):
        raise CompositionError("general pool changed from baseline")

    def compare_capacity(
        demand_bytes: int, supply: ClassSupply, floor_bytes: int
    ) -> CapacityComparison:
        _require_nat(supply.payload_bytes, "supply payload", positive=True)
        if not isinstance(supply.exclusivity, Fraction) or not 0 <= supply.exclusivity <= 1:
            raise CompositionError("exclusivity must be an exact fraction in [0,1]")
        available_bytes = supply.payload_bytes * (1 - supply.exclusivity)
        floor_met = supply.payload_bytes >= floor_bytes
        fits = (
            floor_met
            and supply.exclusivity <= policy.exclusivity_ceiling
            and demand_bytes <= available_bytes
        )
        return CapacityComparison(
            demand_bytes,
            supply.payload_bytes,
            supply.exclusivity,
            available_bytes,
            available_bytes - demand_bytes,
            floor_met,
            fits,
        )

    first_demand_bytes = demand.first_outside_pool_bytes + sum(
        domain.first_pool.payload_bytes for domain in composition.domains
    )
    second_demand_bytes = demand.second_outside_pool_bytes + sum(
        domain.second_pool.payload_bytes for domain in composition.domains
    )
    return PoolPrice(
        compare_capacity(first_demand_bytes, demand.first_supply, policy.first_class_floor_bytes),
        compare_capacity(
            second_demand_bytes, demand.second_supply, policy.second_class_floor_bytes
        ),
        sum(
            domain.first_pool.payload_bytes
            for domain in composition.domains
            if domain.isolated_app is not None
        ),
        sum(
            domain.second_pool.payload_bytes
            for domain in composition.domains
            if domain.isolated_app is not None
        ),
        sum(
            domain.second_pool.payload_bytes
            for domain in composition.domains
            if domain.isolated_app is None
        ),
        policy.owner_sha256,
    )
