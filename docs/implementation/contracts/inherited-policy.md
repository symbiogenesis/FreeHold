# Inherited asset access in the finite host model

Q50e-i exercises the [successor policy](../../spec.md#r-11-005c)
over explicit finite behaviors. The [decision](../../../tools/vos/inherited_policy.py#decide)
uses the same rule for install, rollback, maintenance, recovery and import on a
replacement device. The prior image's review binds the current head, route,
target image, models, checkers, reachable actions and observation translation.
The successor must retain the prior checks. Each transition starts from the
last published binding, including a direct jump to a later image or a return
to an earlier one.

## What the decision checks

The prior inventory associates an asset, lineage and snapshot with its
policy, cumulative spend and access paths. From every requested root, the
[closure](../../../tools/vos/inherited_policy.py#Head.exposed) traverses
directed edges through keys, aliases, derived copies, oracles and readers.
A shared key requires claims for exactly the assets the closure exposes.
A missing binding, unresolved path or missing policy seals the request.
A separate root can expose a smaller, independently covered set.

The reviewer maps each reachable observation into the holder's pinned
vocabulary. Compare each complete grantee, interface, recipient, value,
effect and observation tuple against the policy. This preserves correlations,
such as allowing a printer to receive a raster and the owner to see a display
without granting the printer the display channel. The target must also retain
every required action. Each use charges one lifetime unit to the asset.
Changing the image or wrapping route never resets the charge.

A policy change, including narrowing, requires authority in the current
policy. One independently authenticated prior trusted-path act binds the
epoch, both images, route, asset, lineage, snapshot, both policy meanings
and all newly permitted tuples. It can change one asset in that transition.
Publication advances the epoch with the policy and consumes the act.
The same generation cannot supply its own exception.

## Publication and limits

The [vault](../../../tools/vos/inherited_policy.py#Vault) starts sealed.
Staging confers no authority. Publication checks the exact prior head again,
including uses since staging. The new epoch invalidates old access even if
the retained image later returns. Recovery discards pending work and accepts
only the complete current head. An interruption before publication permits
a fresh attempt against the old binding. An interruption after publication
cannot reinstate the old policy or consume the same approval twice.

Run `python tools/run.py test --only test_inherited_policy` to exercise the
[host controls](../../../tools/tests/test_inherited_policy.py). They enumerate
reachable subsets over a finite display and print example and cut the state
machine before staging, before and after publication and after a charged use.
Separate cases cover shared paths, missing provenance, weakened checks,
independent approval, races, stale restore and recovery after narrowing.

The model assumes authenticated inputs from the prior reviewer and trusted
path, an exhaustive authority graph and behavior enumeration, mediated uses,
a serialized writer and an atomic rollback-resistant head. The production
Q50e transaction still needs the checked relations for actual images,
physical key isolation and revocation, verified holder authorization,
protected publication, crash testing and the
[replacement-device recovery evidence](backup-migration.md#disaster-survivable-saves).
