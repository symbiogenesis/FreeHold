# SPDX-License-Identifier: Apache-2.0
"""Desktop domain placement, one-way wiring and exact pool pricing controls."""

from collections.abc import Callable
from dataclasses import replace
from fractions import Fraction
from functools import partial
from itertools import product
from pathlib import Path

from tests.harness import Case, ensure
from vos import desktop_admission as pools
from vos import desktop_composition as desktop


def fixture() -> desktop.Composition:
    """Synthetic declarations: eight ordinary apps plus two isolated manifests."""
    apps = tuple(desktop.Application(f"app{i}", "holder", (f"part{i}",)) for i in range(8))
    apps += (
        desktop.Application(
            "credentials", "holder", ("credential-manager", "credential-ui"), manifest_isolated=True
        ),
        desktop.Application("private-notes", "holder", ("notes-manager",), holder_isolated=True),
    )
    plans = (
        desktop.Domain(
            "general",
            "holder",
            "general-label",
            None,
            (),
            "part0",
            desktop.PoolExtent(0, 10_000_000),
            desktop.PoolExtent(desktop.GB, desktop.GB),
            (desktop.Reservation(0, 0, 60, 100),),
        ),
        desktop.Domain(
            "credentials",
            "holder",
            "credential-label",
            "credentials",
            (),
            "credential-manager",
            desktop.PoolExtent(10_000_000, 2_000_000),
            desktop.PoolExtent(2 * desktop.GB, 100_000_000),
            (desktop.Reservation(0, 60, 20, 100),),
        ),
        desktop.Domain(
            "notes",
            "holder",
            "notes-label",
            "private-notes",
            (),
            "notes-manager",
            desktop.PoolExtent(12_000_000, 3_000_000),
            desktop.PoolExtent(2 * desktop.GB + 100_000_000, 200_000_000),
            (desktop.Reservation(0, 80, 20, 100),),
        ),
    )
    edges = (
        desktop.Endpoint("part0", "credential-manager", "session_requests"),
        desktop.Endpoint("part0", "notes-manager", "session_requests"),
    )
    return desktop.compose(apps, plans, edges)


def refused(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except desktop.CompositionError as exc:
        ensure(reason in str(exc), f"wrong refusal: {exc}")
    else:
        raise AssertionError(f"accepted without {reason}")


def with_domain(
    composition: desktop.Composition, index: int, replacement: desktop.Domain
) -> desktop.Composition:
    return replace(
        composition,
        domains=(*composition.domains[:index], replacement, *composition.domains[index + 1 :]),
    )


def both_declarations_place_the_manifest() -> None:
    composition = fixture()
    ensure(len(composition.domains[0].members) == 8, "general live-member floor changed")
    ensure(
        composition.domains[1].members == ("credential-manager", "credential-ui"),
        "one manifest's multiple compartments lost",
    )
    ensure(composition.domains[2].members == ("notes-manager",), "holder declaration ignored")
    ensure(composition.domains[0].second_pool.payload_bytes == desktop.GB, "general pool changed")
    apps = tuple(
        replace(app, holder_isolated=False) if app.id == "credentials" else app
        for app in composition.applications
    )
    desktop.admit(replace(composition, applications=apps))


def required_placement_refusals() -> None:
    composition = fixture()
    bad_general = replace(
        composition.domains[0], members=(*composition.domains[0].members, "credential-ui")
    )
    refused(lambda: desktop.admit(with_domain(composition, 0, bad_general)), "declared-isolated")
    second_app = replace(
        composition.domains[1], members=(*composition.domains[1].members, "notes-manager")
    )
    refused(lambda: desktop.admit(with_domain(composition, 1, second_app)), "declared-isolated")
    missing = replace(composition.domains[0], members=composition.domains[0].members[:-1])
    refused(lambda: desktop.admit(with_domain(composition, 0, missing)), "lacks domain placement")
    duplicated = replace(
        composition.domains[1], members=(*composition.domains[1].members, "credential-ui")
    )
    refused(lambda: desktop.admit(with_domain(composition, 1, duplicated)), "duplicate identity")
    refused(
        lambda: desktop.admit(replace(composition, domains=composition.domains[1:])),
        "general domain",
    )
    # A wrong isolated-app declaration cannot sneak in a second manifest.
    wrong = replace(composition.domains[1], isolated_app="private-notes")
    refused(lambda: desktop.admit(with_domain(composition, 1, wrong)), "declared-isolated")


def required_wiring_refusals() -> None:
    composition = fixture()
    for edge in (
        desktop.Endpoint("credential-ui", "part1", "ring"),
        desktop.Endpoint("part1", "credential-ui", "session_requests"),
        desktop.Endpoint("credential-manager", "notes-manager", "session_requests"),
    ):
        candidate = replace(composition, edges=(*composition.edges, edge))
        refused(partial(desktop.admit, candidate), "forbidden edge")
    for edge in (
        replace(composition.edges[0], carries_back=True),
        replace(composition.edges[0], capability_slot=True),
        replace(composition.edges[0], kind="register"),
    ):
        candidate = replace(composition, edges=(edge, composition.edges[1]))
        refused(partial(desktop.admit, candidate), "forbidden edge")
    refused(
        lambda: desktop.admit(replace(composition, edges=composition.edges[:1])), "missing one-way"
    )
    refused(
        lambda: desktop.admit(
            replace(composition, edges=composition.edges + composition.edges[:1])
        ),
        "duplicate session",
    )


def envelopes_do_not_share_state_or_reservations() -> None:
    composition = fixture()
    refused(
        lambda: desktop.admit(
            with_domain(composition, 1, replace(composition.domains[1], label="general-label"))
        ),
        "domain labels",
    )
    refused(
        lambda: desktop.admit(
            with_domain(
                composition,
                1,
                replace(composition.domains[1], first_pool=composition.domains[0].first_pool),
            )
        ),
        "pools shared",
    )
    refused(
        lambda: desktop.admit(
            with_domain(
                composition,
                1,
                replace(
                    composition.domains[1], reservations=(desktop.Reservation(0, 59, 20, 100),)
                ),
            )
        ),
        "reservations overlap",
    )
    refused(
        lambda: desktop.admit(
            with_domain(
                composition,
                1,
                replace(
                    composition.domains[1], reservations=(desktop.Reservation(0, 60, 20, 200),)
                ),
            )
        ),
        "inconsistent frame",
    )
    refused(
        lambda: desktop.admit(
            with_domain(
                composition,
                1,
                replace(
                    composition.domains[1], reservations=composition.domains[1].reservations * 2
                ),
            )
        ),
        "duplicate domain reservation",
    )
    shared = composition.domains[0].reservations[0]
    refused(
        lambda: desktop.admit(
            with_domain(composition, 1, replace(composition.domains[1], reservations=(shared,)))
        ),
        "reservations overlap",
    )
    refused(
        lambda: desktop.admit(
            with_domain(
                composition,
                0,
                replace(
                    composition.domains[0],
                    second_pool=desktop.PoolExtent(desktop.GB, desktop.GB - 1),
                ),
            )
        ),
        "below floor",
    )


def fixed_shapes_and_browser_exclusion() -> None:
    composition = fixture()
    for app in (
        replace(composition.applications[1], labels_served=2),
        replace(composition.applications[1], owes_deadline=True),
        replace(composition.applications[1], holds_platform_secret=True),
        replace(composition.applications[1], device_authority=True),
        replace(composition.applications[1], fixed_kind="DeviceDriver"),
        replace(composition.applications[1], browser_origin=True),
    ):
        candidate = replace(
            composition,
            applications=(composition.applications[0], app, *composition.applications[2:]),
        )
        refused(partial(desktop.admit, candidate), "fixed-tier shape or browser")
    fixed_app = desktop.Application("network", "holder", ("network",), owes_deadline=True)
    desktop.admit(
        replace(
            composition,
            applications=(*composition.applications, fixed_app),
            fixed_members=("network",),
        )
    )
    refused(
        lambda: desktop.admit(
            replace(composition, applications=(*composition.applications, fixed_app))
        ),
        "lacks fixed placement",
    )


def pricing_operand_validation_and_exact_thresholds() -> None:
    composition = fixture()
    policy = desktop.read_policy()
    baseline = (("general", composition.domains[0].first_pool, composition.domains[0].second_pool),)
    demand = desktop.RosterDemand(
        385_000_000,
        1_900_000_000,
        desktop.ClassSupply(policy.first_class_floor_bytes, policy.exclusivity_ceiling),
        desktop.ClassSupply(policy.second_class_floor_bytes, policy.exclusivity_ceiling),
    )
    price = desktop.price_pools(composition, demand, baseline)
    ensure(
        price.first.demand_bytes == 400_000_000 and price.first.fits,
        "exact first-class equality failed",
    )
    ensure(
        price.second.demand_bytes == 3_200_000_000 and price.second.fits,
        "exact second-class equality failed",
    )
    ensure(
        price.isolated_first_bytes == 5_000_000
        and price.isolated_second_bytes == 300_000_000
        and price.general_second_bytes == desktop.GB,
        "isolated pools not additive",
    )
    ensure(
        not desktop.price_pools(
            composition, replace(demand, first_outside_pool_bytes=385_000_001), baseline
        ).first.fits,
        "one excess byte accepted",
    )
    ensure(
        not desktop.price_pools(
            composition,
            replace(
                demand,
                second_supply=desktop.ClassSupply(
                    policy.second_class_floor_bytes,
                    policy.exclusivity_ceiling + Fraction(1, 1_000_000_000),
                ),
            ),
            baseline,
        ).second.fits,
        "exclusivity above 20 percent accepted",
    )
    ensure(
        not desktop.price_pools(
            composition,
            replace(
                demand,
                first_supply=desktop.ClassSupply(policy.first_class_floor_bytes - 1, Fraction(0)),
            ),
            baseline,
        ).first.fits,
        "supply floor ignored",
    )
    changed = with_domain(
        composition, 0, replace(composition.domains[0], first_pool=desktop.PoolExtent(0, 9_000_000))
    )
    refused(lambda: desktop.price_pools(changed, demand, baseline), "general pool changed")
    refused(
        lambda: desktop.price_pools(
            composition, replace(demand, first_outside_pool_bytes=True), baseline
        ),
        "integer required",
    )
    malformed_supply = replace(demand.first_supply, exclusivity=0.2)
    refused(
        lambda: desktop.price_pools(
            composition, replace(demand, first_supply=malformed_supply), baseline
        ),
        "exact fraction",
    )


def malformed_and_cross_profile_compositions_are_refused() -> None:
    composition = fixture()
    app = replace(composition.applications[1], profile="another-holder")
    refused(
        lambda: desktop.admit(
            replace(
                composition,
                applications=(composition.applications[0], app, *composition.applications[2:]),
            )
        ),
        "another profile",
    )
    bad = replace(composition.applications[1], manifest_isolated=1)
    refused(
        lambda: desktop.admit(
            replace(
                composition,
                applications=(composition.applications[0], bad, *composition.applications[2:]),
            )
        ),
        "boolean required",
    )
    refused(
        lambda: desktop.compose(composition.applications, composition.domains, composition.edges),
        "empty envelope",
    )


def owner_policy_is_derived_and_fails_closed() -> None:
    text = Path(__file__).resolve().parents[2] / "docs/requirements-register.md"
    source = text.read_text(encoding="utf-8")
    policy = desktop.policy_from_text(source)
    changed = source.replace(
        "usable second-class capacity of at least 4 GB of payload",
        "usable second-class capacity of at least 5 GB of payload",
    )
    raised = desktop.policy_from_text(changed)
    ensure(
        raised.second_class_floor_bytes == policy.second_class_floor_bytes + desktop.GB
        and raised.owner_sha256 != policy.owner_sha256,
        "owner edit did not move policy",
    )
    refused(
        lambda: desktop.policy_from_text(source.replace("single planar tier at order", "tier at")),
        "unsupported or ambiguous",
    )
    entry = next(line for line in source.splitlines() if line.startswith("**R-18-004b** "))
    refused(lambda: desktop.policy_from_text(source + "\n" + entry), "missing or ambiguous")
    refused(
        lambda: desktop.policy_from_text(source.replace("**R-18-004b**", "**R-18-999**")),
        "missing or ambiguous",
    )


def independent_profiles_can_install_the_same_application() -> None:
    composition = fixture()
    app = desktop.Application("app0", "other-holder", ("other-shell",))
    domain = desktop.Domain(
        "other-general",
        "other-holder",
        "other-label",
        None,
        ("other-shell",),
        "other-shell",
        desktop.PoolExtent(15_000_000, 2_000_000),
        desktop.PoolExtent(3 * desktop.GB, desktop.GB),
        (desktop.Reservation(1, 0, 100, 100),),
    )
    desktop.admit(
        replace(
            composition,
            applications=(*composition.applications, app),
            domains=(*composition.domains, domain),
        )
    )
    refused(
        lambda: desktop.admit(
            replace(
                composition, applications=(*composition.applications, composition.applications[0])
            )
        ),
        "duplicate identity within profile",
    )


def _local_pool(capacity: int, peer_capacity: int, *, live: bool) -> pools.PoolState:
    # Give each principal one member at the same local ID. The launch floor
    # of the interactive app consumes its entire class.
    member = pools.PoolMember(0, 1 if live else capacity, 0, 0, live, False,
                              False, False, True, True, 0)
    return pools.PoolState(capacity, 0, None, 0, peer_capacity, (member,))


def _press_build(pool: pools.PoolState, pressure: str) -> pools.PoolState:
    if pressure == "idle":
        return pool
    filled = pools.alloc_chunk(pool, 0, pool.free_bytes)
    ensure(filled.outcome == pools.LadderOutcome.GRANTED, "build lost its reservation")
    full = filled.state
    if pressure == "awaiting_sweep":
        member, = full.members
        dirty = replace(full, members=(replace(member, sheddable_bytes=member.extra_bytes),))
        full = pools.shed_owner_local(dirty).state
        ensure(full.quarantined_bytes == pool.free_bytes, "build quarantine lost")
    for _ in range(2):
        refused_chunk = pools.alloc_chunk(full, 0, 1)
        ensure(refused_chunk.outcome == pools.LadderOutcome.REFUSE_REQUEST
               and refused_chunk.state == full, "full build borrowed storage")
    return full


def launch_under_peer_pressure() -> None:
    """Run [both launch orders](../../docs/implementation/contracts/product-gate.md#launch-order-under-pool-pressure)
    on two disjoint envelopes from the placement reference.
    """
    sample = fixture()
    build = replace(sample.domains[0], members=("part0",))
    interactive = sample.domains[2]
    pair = desktop.Composition((sample.applications[0], sample.applications[-1]),
                               (build, interactive), (sample.edges[-1],))
    desktop.admit(pair)
    # Lending a dormant extent to the build must already fail at composition.
    for loan in (replace(build, first_pool=interactive.first_pool),
                 replace(build, second_pool=replace(build.second_pool, base=interactive.second_pool.base))):
        refused(partial(desktop.admit, with_domain(pair, 0, loan)), "pools shared across domains")
    a, b = build.first_pool.payload_bytes, build.second_pool.payload_bytes
    x, y = interactive.first_pool.payload_bytes, interactive.second_pool.payload_bytes
    build_first, build_second = _local_pool(a, x, live=True), _local_pool(b, y, live=True)
    first, second = _local_pool(x, a, live=False), _local_pool(y, b, live=False)
    for fast, bulk in product(("idle", "full", "awaiting_sweep"), repeat=2):
        for q1, q2 in product((0, 1), repeat=2):
            left = replace(first, quarantined_bytes=q1)
            right = replace(second, quarantined_bytes=q2)
            # The caller can observe its entire allocation history. Only
            # the peer's reserved extent is an input to that history.
            early = pools.launch_floors(left, right, 0)
            busy = _press_build(build_first, fast), _press_build(build_second, bulk)
            late = pools.launch_floors(
                replace(left, other_domain_bytes=busy[0].committed_bytes + busy[0].free_bytes),
                replace(right, other_domain_bytes=busy[1].committed_bytes + busy[1].free_bytes), 0,
            )
            ensure(early == late, "peer pressure changed interactive launch")
            outcome, first_after, second_after = late
            if q1 or q2:
                ensure(late == (pools.LadderOutcome.REFUSE_LAUNCH, left, right),
                       "partial launch or premature reuse")
                outcome, first_after, second_after = pools.launch_floors(
                    pools.complete_reuse_barrier(left), pools.complete_reuse_barrier(right), 0,
                )
            ensure(outcome == pools.LadderOutcome.GRANTED and first_after.used_bytes == x
                   and second_after.used_bytes == y, "exact floors unavailable after sweep")
            ensure(pools.launch_floors(first_after, second_after, 0) ==
                   (pools.LadderOutcome.REFUSE_LAUNCH, first_after, second_after),
                   "live activation launched twice")
            retired = pools.hibernate_lru(first_after).state, pools.hibernate_lru(second_after).state
            ensure(pools.launch_floors(*retired, 0) == (pools.LadderOutcome.REFUSE_LAUNCH, *retired),
                   "restore bypassed quarantine")
            restored = pools.launch_floors(pools.complete_reuse_barrier(retired[0]),
                                           pools.complete_reuse_barrier(retired[1]), 0)
            ensure(restored == (outcome, first_after, second_after), "restore changed floors")
    try:
        pools.launch_floors(first, build_second, 0)
    except pools.DesktopAdmissionError as exc:
        ensure("rosters" in str(exc), "wrong mixed-class refusal")
    else:
        raise AssertionError("inconsistent activation across memory classes")


def cases() -> list[Case]:
    return [
        Case(fn.__name__, fn)
        for fn in (
            both_declarations_place_the_manifest,
            required_placement_refusals,
            required_wiring_refusals,
            envelopes_do_not_share_state_or_reservations,
            fixed_shapes_and_browser_exclusion,
            pricing_operand_validation_and_exact_thresholds,
            malformed_and_cross_profile_compositions_are_refused,
            owner_policy_is_derived_and_fails_closed,
            independent_profiles_can_install_the_same_application,
            launch_under_peer_pressure,
        )
    ]
