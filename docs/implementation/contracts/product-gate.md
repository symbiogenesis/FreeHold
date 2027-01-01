# The Product-Gate Contract: Absolute Limits, the Result Record, and What Rejects a Candidate

> Non-normative, governed by [R-18-004a](../../requirements-register.md). This contract fixes limits, result records and rejection predicates before any candidate exists, preventing limits tailored to a candidate. It contains no candidate verdict.
> The register takes precedence. [Performance estimates](../../performance/performance-estimates.md) remain estimates; this gate evaluates measurements and cites estimate rows by ID without copying their figures.

## How to read this

R-18-004a requires seven workloads to run together at specified quality on one
configuration. Optional local inference can use an R-04-010b module or an
R-12-085 host service. Ternary quantization is recommended for local LLMs, and
R-18-004b's larger main-memory budgets support general-purpose workloads.
R-18-004c names the evidence needed to judge each clause.

Q1 sets absolute user-facing limits before candidate measurement. The gate
covers response latency, sustained power and temperature, capacity refusals,
update turnaround and offline operation. It exercises transitions where a
security-preserving refusal can still interrupt the user's work. [Project plan](../../../PLAN.md)

Three rules govern the limits:

- **Cite existing figures by their owning clause or row.** Limits reference register clauses and estimates rows by ID, without repeating their numbers. [The checker's compounds group](../../../tools/check-rules.md) checks the estimates' arithmetic. Numbers this contract owns appear in one declared-parameters table with their status.
- **Use the evidence required for the quantity being judged.** A cycle count becomes a wall-clock bound only with R-17-041's latency magnitudes and R-11-017's selected operating point and slot share. Each [§2](#2-the-limits) row names the stage of R-18-004c's evidence ladder that can decide it. Section 4 rejects a report that claims a verdict from an earlier, insufficient instrument.
- **Ratify proposed limits before enforcing them.** Sustained power and enclosure temperature require silicon measurements. Q10 assigns ratification of the proposed limits to the product owner. [Declared limits](#2-the-limits)

R-18-004d's versioned demonstration set supplies the per-member details: live compartments, population rung, the desktop's live principals, distinct domain reservations, member weights and reference interactive member, composited surfaces, radio state, input cadence and pass condition. It must be fixed before R-15-108's exploration. Section 1 defines capabilities and transitions without fixing those details.
This contract specifies the result format and rejection rules, following [the freeze contract's report and gate](freeze-measurement.md#7-the-report) and [the bank-count contract's inadmissibility table](../../hardware/bank-count-dse-contract.md#5-what-makes-a-report-inadmissible). It implements no measurement instrument and contains no candidate measurements. Q1's completion means *gate authored, nothing measured*.

## 1. The workload

The workload comprises R-18-004a's seven active members, cited by clause (plus optional `M-vii` when host software inference or an `R-04-010b` module is explicitly composed), and seven transitions. These exercise contention and interruptions that can cause refusals, reboots or service loss. R-18-004d's versioned demonstration set must supply the concrete scripts.

| Id | Member or transition | Stated against | What the limits of [§2](#2-the-limits) read over it |
| --- | --- | --- | --- |
| M-i | call | R-18-004a(i) | the audio deadline class over the call's sixty minutes |
| M-ii | data | R-18-004a(ii) | the rates inside the admitted slots |
| M-iii | secure session | R-18-004a(iii) | the two handshake bounds |
| M-iv | camera | R-18-004a(iv) | the webcam stream's frame cadence, concurrent with M-i |
| M-v | media | R-18-004a(v) | the decoded stream beside audio and the compositor, inside the declared ceiling |
| M-vi | desktop | R-18-004a(vi) | distinct live desktop principals and per-domain pools, R-11-006c's derived focus dispatch bound and the reference member's input-to-response time with a build running across the loaded roster |
| M-vii | inference *(optional; `R-18-004a(vii)` retired)* | optional when `R-12-085` software inference or `R-04-010b` module is composed (ternary quantization recommended for LLMs) | if composed, the declared token/quality predicate against [§2](#2-the-limits)'s quality limit (off host RAM when served by `R-04-010b`) |
| M-viii | content | R-18-004a(viii) | the formats opened through the handler graph |
| T-1 | a video call started during a build | M-i and M-iv arriving while M-vi runs a build among its members | M-i's and M-iv's deadlines both hold, and the input-to-response bound holds through the switch of focus to the call |
| T-2 | a large incoming object during sustained bulk use | M-viii's object arriving over M-ii alongside M-vi's bulk pool (and optional M-vii context when composed) | M-vi's pool and any composed M-vii rate hold, the object's bounded pool answers without hibernating a member the user is using, and the bound holds with the live set in force |
| T-3 | lost connectivity | M-ii's link dropping during M-i, M-iii or optional M-vii | the members that need no link hold, the ones that do refuse in their own units, and nothing waits on a peer, composition included |
| T-4 | a full pool | a named principal's reserved elastic pool reaching R-08-047's typed exhausted verdict during M-vi with its members at their floors | the refusal stays in that principal's envelope, R-08-047d's ladder preserves its protected and focused members, and peer timing, queue service and reservations remain within the approved observations and bounds |
| T-5 | an update with durable work pending | R-13-001a's generation committing while M-viii holds unsaved work in an enumerated mutable volume | the work survives the boot R-10-026 fixes, the device returns with the desktop's declared resume set, and the turnaround limit holds |
| T-6 | a lock and an unlock across active workloads | R-09-019's lock arriving while M-vi holds its live members (and optional M-vii holds context if host inference is composed), then R-09-018's unlock | the device is interactive within the wake ceiling of the unlock, returns with the desktop's declared resume set, any composed optional M-vii weights are re-verified in place rather than refilled (R-15-190b), and no session-derived byte survives the lock on the second class (R-15-247t) |
| T-7 | build and replace an application during desktop use | R-14-013e's Wasm bundle built locally while M-vi and M-i remain active | check object safety and launch the first guest, replace its bundle and check the changed guest before launch in the same generation, with the old binding retired and no fixed-tier deadline missed |

The first five transitions are the ones [the critique](../../background/critique.md) names as what comfort wants beyond the floor, restated for the laptop: a call while other work runs, a large incoming object during sustained bulk use, lost connectivity, a full pool, and an update with durable work pending. T-6 is the re-execution of the measured chain a user meets most, the case the boot and wake ceilings of [§2](#2-the-limits) are read over. T-7 is the app iteration R-18-004e requires. None adds a member to the seven-active-member workload floor.

### Launch order under pool pressure

Pair T-1 and T-4 on one frozen roster. Reserve the interactive principal's
floor in each memory class, quarantine allowance, queue cells, service
opportunities, core, bank and fabric grants even while it is dormant.
At a fixed launch instant vary only the build principal's private history.
Run it idle, full with live allocations, full with space awaiting reuse,
and repeatedly requesting one allocation beyond capacity. Move that
pressure across launch and repeat across close and restore. Exercise each
class separately and both together. Keep public inputs, focus, schedule
phase and authorized disclosures matched in each pair.

Record the per-class reservations, live and quarantined spans, refusal
and ladder actions, queue occupancy and service instants through the
first response and reuse barrier. With its own floor available the
interactive principal must launch in every run. With its own floor short,
it must refuse atomically, even beside an idle build. Check the derived
dispatch and measured response limits separately. Compare the joint
observations permitted to the other principals under
[R-14-011d](../../spec.md#r-14-011d), including prior occupants. A changed
deterministic service instant fails even when both responses meet the
deadline. For randomized observations the distribution proof remains
necessary. Keep the build's private diagnostics off peer interfaces.

Generate controls that lend a dormant slot, count a quarantined slot as
free, leave a partial reservation after refusal or delay a peer through
a shared queue. The host pool fixture can check allocation and reuse
histories. The installed queue, timing and observation evidence belongs
to the target campaign.

## 2. The limits

One row per limit. *Stated against* is the clause or row the limit reads, by id; *pass* and *fail* are in the user's units and copy no figure the cited clause owns; *decided by* is the rung of R-18-004c's ladder whose instrument can reach the row, and a row is not deemed met at any earlier rung; *what would change it* names the artifact whose arrival moves the row. Where a value is this document's own, the cell names the declared parameter that carries it.

| Id | Limit | Stated against | Pass | Fail | Ground | Decided by | What would change it |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PL-1 | Response latency at every desktop load | R-18-004a(vi), R-11-006c | the derived focus dispatch bound holds at every admissible load of the desktop domains, and the reference member's measured input-to-response holds with every other live member runnable and a build among them | either bound is exceeded, or the configuration carries fewer live members than R-18-004a(vi) requires | both bounds are absolute and do not move with the refresh rate the composition declares; the dispatch bound is derived and the response time measured, because the member's own code carries no WCET (R-07-037h) | the composed system for the dispatch bound's arithmetic; R-17-041's magnitudes with R-11-017's artifact for its wall-clock value; one device-side clock for the measured time | R-18-004a(vi)'s absolute bounds, which are a register act; R-11-006c derives the per-composition dispatch bound and states the admission failure, and moves nothing here |
| PL-2 | Response latency through every transition | PL-1 over T-1 to T-7 | the same bounds hold through each transition with no relaxation, with the live set in force when the transition began | any input-to-response during a transition exceeds the bound, or the bound is met only because R-08-047d's ladder hibernated a member the user was using | a hibernation is a capacity action and not a latency lever, so meeting the bound by shedding the user's work is the failure this row exists to name | as PL-1 | as PL-1 |
| PL-3 | Member bounds and deadlines | R-18-004a(i), (iii), (iv), (v) | every bound and deadline the four clauses state holds over the member's whole stated duration, with the members of [§1](#1-the-workload) concurrent | any one misses, no member trading against another | the clauses already state their quantities; this row adds only that they are read concurrently over the transitions and not one member at a time | R-17-041's magnitudes with R-11-017's artifact; the emulator decides none of them, being functional | the clauses themselves, each a register act |
| PL-4 | Sustained power | R-18-004c's declared per-mode average-power figure and the declared battery capacity that clause obliges beside it, read by R-12-065's on-die gauging | the measured average over each member's stated duration is at or below the mode's declared figure, and every declared figure is at or below DP-1 | a measured average above the declaration, or a declaration above DP-1 | the declaration is a composition-time figure the register obliges and gives no value for; DP-1 is the value the product's owner gives it, so the row fails in two directions, at composition against DP-1 and at silicon against the declaration | the declaration side on the composed system; the measured side by silicon only, no pre-silicon artifact reaching joules (R-18-004c) | DP-1's ratification; R-15-247m's refresh-power term entering the declared figure |
| PL-5 | Temperature | R-15-193, R-17-030b, R-15-247m's hot corner | no thermal trip fires during any member or transition of [§1](#1-the-workload), and the enclosure stays at or below DP-2 throughout | a trip fires, since the transition it triggers exempts nothing that is running; or the enclosure exceeds DP-2 | thermal posture is fail-stop rather than modulation, so the only way to meet this row is to be provisioned so that the trip never engages on the workload, which is what TDP-provisioning promises and nothing pre-silicon measures | silicon only | DP-2's ratification; the enclosure the product's owner chooses |
| PL-6 | Capacity refusals | R-08-047, R-08-047d, R-12-087, R-16-025, R-17-030u, R-17-030zd | every typed exhausted verdict raised during [§1](#1-the-workload) lands on a request outside the seven active members' pass conditions (and any composed optional M-vii), and no ladder action taken steps a rung down, hibernates, suspends, or terminates a compartment a member's pass condition runs in | a refusal or a ladder action causes any member to miss its pass condition, or T-4's refusal lands anywhere but on the request that filled the pool | a refusal is correct by the register and a product failure by this row when it lands on the floor's own work; the two are separated by *where* the refusal lands, which the record's `refusals` block carries per event | the composed system and the functional emulator for the occupancy-driven detectors, a full pool being a footprint fact; R-17-041's magnitudes with R-11-017's artifact for the deadline-driven ones | R-12-087's mapping, a composition-time declaration |
| PL-7 | Native update turnaround | R-13-001a, R-17-035a, R-11-001, R-10-026, R-09-006b for the restart component | from the device naming a new roster to the new generation running with the desktop's declared resume set, with every byte of the enumerated mutable volumes intact, within DP-3 over M-ii's declared 802.11 rate | above DP-3; or work in an enumerated mutable volume lost; or the device returning without its declared resume set | a native install is a generation and costs a boot, which R-17-035a books as the latency half of the generation-boundary seam; this row is where that seam gets a number, and the number is the product's owner's | one device-side clock reading on FPGA or silicon; the host-side build, proof and transfer components are recorded beside it in `host_elapsed` and never summed into it | DP-3's ratification; the build, proof, transfer, restart and recovery figures Q9 measures |
| PL-8 | Operation and installation with nothing reachable | R-13-027, R-18-004e, R-16-008, R-09-028 | with no network reachable, every member and transition of [§1](#1-the-workload) holds on the running generation, the automatic and user-driven rollback both run, R-12-087's ladder runs to its end, and a native install whose roster the store already holds the sources for composes, signs, admits and boots, and a locally built Wasm app bundle validates, launches and is replaced without boot | any member, transition, rollback or ladder action needs a peer to complete, or a local native install or same-session guest launch cannot complete | the composer is untrusted and resident, so nothing a running generation does may depend on another machine and the only external contribution to an offline native install is an independent detached holder endorsement; T-3 is this row's transition and T-5's install is the act this row now requires to complete rather than the one refusal it permits, only fetching an absent object can require a network peer | the composed system and the functional emulator, this being a completeness fact and not a timed one, native turnaround being PL-7's and guest iteration PL-11's | none short of a register act making composition depend on a service, which R-13-027 and R-18-004e refuse |
| PL-9 | Optional inference quality *(gated when M-vii is composed)* | optional R-12-085 / R-12-085f model and declared context (ternary recommended); Q4's quality instrument | over the declared task set, the quantized weight's mean per-token KL divergence from the widest weight of the same model is at or below DP-4 and its top-1 agreement with that weight is at or above DP-5 | either comparator misses | a token rate met by a weight too narrow to answer is no member met; the comparator is the same model at its widest weight, so the row scores the quantization and never the model | Q4's host-side quality instrument, a logit comparison of the two weights and not `llama-bench`, recorded in the `quality` block; no target artifact is needed to decide it | DP-4's and DP-5's ratification; Q4's measured quality-acceptable configuration |
| PL-10 | Boot and wake latency | R-09-006b, R-15-190b, R-15-198a | the composed constant for wake to interactive is at or below DP-6 and for cold boot to interactive at or below DP-7, and one device-side clock reading over T-6's unlock and over T-5's boot lands at or below the matching constant | a constant above its ceiling; or a reading above its constant, which R-09-006b makes a defect of the composition's arithmetic and not a variance | the figure is a composition constant stated ahead of the boot, so the row fails in two directions, at composition against the ceiling and at silicon against the constant; *interactive* is M-vi's first input-to-response with the desktop's declared resume set, the shell island's release point under R-15-198a, and inference-ready (when optional host inference is composed) is a later release point PL-3 reads over M-vii | the constant side on the composed system; the reading by one device-side clock on FPGA or silicon, the functional emulator reaching nothing timed | DP-6's and DP-7's ratification; the hashing and NAND rates the composition declares; R-15-247m's discharge dwell and the start-up sample budget the TRNG contract's TM-13 supplies, both terms of the constant |
| PL-11 | Same-session app iteration | R-14-013e through R-14-013h, R-18-004e, T-7 | local and fetched bundles launch and replace under one unchanged generation, both sides of commit have the declared failure result, stale bindings fail, fixed-tier and PL-2 bounds hold; ready-bundle launch and the declared small edit meet DP-8 and DP-9, with cold/reused results and all phase costs recorded | a boot is required, identity or retirement fails, pre-commit refusal kills the old app, acknowledged durable work is lost, any bound is missed, or phase/peak-memory evidence is absent | no reboot is a lifecycle property; useful response and iteration time require separate measurements | composed system and functional emulator for lifecycle/authority; timed results use one device-side clock on FPGA or silicon with the declared operating point, never a functional-emulator duration | Q34f/Q34g evidence and DP-8/DP-9 ratification |

### Declared parameters

The report's `manifest` records each declared parameter and its status. All
values here are `proposed`. A parameter becomes `ratified` when the product
owner records the decision under Q10. If a report uses a proposed value, its
verdict identifies that status.

| Parameter | Value | Status | Ground | What would change it |
| --- | --- | --- | --- | --- |
| DP-1, sustained device power ceiling | 10 W, averaged over each member's stated duration, whichever admitted mode is live | proposed | a fanless laptop-class envelope, chosen so that R-15-193's trip is provisioned above the workload rather than met by it; R-15-163 tightens the headroom sequential 3D leaves under it | the product's owner's form factor and cooling; the declared battery capacity R-18-004c obliges, read by R-12-065's gauging; R-15-247m's refresh power at capacity |
| DP-2, enclosure temperature ceiling | 43 °C at any palm-rest, keyboard or underside point, during any member or transition | proposed | a laptop contact-temperature limit beneath the junction trip, the trip being the hard stop R-15-193 fixes and this the comfort limit under it | the enclosure material and the touch-temperature standard the product's owner certifies against |
| DP-3, update turnaround ceiling | 15 min from the device naming a roster to the new generation running with the desktop's declared resume set, over M-ii's declared 802.11 rate | proposed | R-17-035a's latency half is a cost the register books and gives no number; Q9 measures its build, proof, transfer, restart and recovery components, and this is the whole they are read against | Q9's measured components; the dependency-identity cache rule Q9 states |
| DP-4, inference KL-divergence ceiling | 0.05 nats, mean per token over the declared task set, quantized against the widest weight of the same model | proposed | For optional local LLM compositions (with ternary quantization recommended whenever LLMs are involved), Q4's item text makes useful quality and not nominal parameter count the decider, and KL divergence is the comparator Q4's quality instrument reports; that instrument is not `llama-bench`, which reports throughput and no divergence, but a logit comparison of the quantized weight against the widest weight, the kind llama.cpp's perplexity tool produces in its KL-divergence mode | Q4's measured quality-acceptable configuration |
| DP-5, inference top-1 agreement floor | 0.95, over the same task set and the same pair of weights | proposed | the second comparator that same quality instrument reports, a token-level agreement being what a user of a quantized model notices where a divergence figure is not | as DP-4 |
| DP-6, wake-to-interactive ceiling | 1.0 s from the credential match to M-vi's first input-to-response with the desktop's declared resume set (R-14-011c), over T-6 | proposed | a lock and unlock is the chain re-execution a user meets most, and a device that re-measures rather than resumes must not be felt to; R-15-190b keeps the weights and R-15-198a releases the shell island ahead of them, so what the term holds is the shell island's own bring-up and the durable-state restore | the product's owner's form factor; the declared hashing and NAND rates; Q33's measured terms of the constant |
| DP-7, cold-boot-to-interactive ceiling | 10 s from power applied to M-vi's first input-to-response, every second-class domain OFF at the start | proposed | the cold path fills every bulk domain from storage and carries the whole start-up sample budget, and this is the ceiling [the TRNG contract](../../hardware/trng-source-model-contract.md) reported as absent; it is read against the constant R-09-006b states and never against a measurement alone | as DP-6; the start-up sample budget TM-13 supplies |
| DP-8, ready-bundle launch ceiling | 1.0 s from launch of a complete local bundle to its first useful response, for both cold and reused validation under T-7's declared load, excluding explicit consent wait | proposed | a launch without reboot must also respond promptly; the fixed workload names bundle size, limits, service use and first useful response before measurement | Q34f's device measurements and the product owner's ratification |
| DP-9, small-edit iteration ceiling | 5.0 s from acceptance of the workload's named source edit to the changed app's first useful response with reusable build inputs, excluding explicit consent wait | proposed | the versioned workload fixes the source closure and edit before measuring; this is not a bound for arbitrary programs or all clean builds, which are reported separately | Q34f's complete build/validation/replacement measurements and the product owner's ratification |

## 3. The record

Each result follows the [freeze contract's generated report and `manifest` conventions](freeze-measurement.md#7-the-report), with the product blocks and columns below. The gate of [§4](#4-the-gate) reads the machine-readable record.

### Blocks

| Block | What it carries |
| --- | --- |
| `manifest` | image hash, composer commit, Sail model revision, the devicetree and mode-schedule hash, profile revision, and the declared parameters in force with their status |
| `workload` | the [§1](#1-the-workload) member id, the transition id where one applies, and the version of the demonstration set once R-18-004d fixes one, `n/a` until then |
| `quality` | the member's pass condition in the unit of the clause it feeds, and for optional M-vii (when composed) the two quality comparators PL-9 reads and the task set they were taken over |
| `memory` | per-class resident bytes as the whole-program plan places them, each class's declared τ, the population rung in force, and the desktop pools' per-domain, per-class extents and occupancies under the frozen roster |
| `assumptions` | the operating point per R-11-017, and the declared per-mode power figure and the declared battery capacity, both per R-18-004c, the capacity being what R-12-065's gauging reads |
| `method` | the instrument, its revision, the predicate each count was taken with, and the uncertainty stated as a range and its ground |
| `results` | one entry per limit, carrying the four column families `host_elapsed`, `target_model_cycles`, `fpga_observed` and `silicon_measured`, each present and each `n/a` where the axis does not apply |
| `app_iteration` | for T-7: source edit and closure, bundle/engine/profile/ABI identities, host count and live load, old/new epochs and commit result; cold/reused phase timings and consent wait; cache identity/invalidation, native-service comparator and copy costs; shared/private/staging/quarantine peaks; `n/a` for other transitions |
| `refusals` | one entry per typed exhausted verdict and per ladder action raised during the run: the pool, the request it landed on, the action taken, and whether that request is inside a member's pass condition |
| `verdict` | per limit: `pass`, `fail`, or `undecided` with the rung of R-18-004c's ladder that would decide it, and whether any value it was read against is `proposed` |

### Skeleton

```json
{
  "manifest": {
    "image_hash": "<hash of the composed image>",
    "composer_commit": "<commit>",
    "sail_model_revision": "<revision the cycle columns were taken from>",
    "devicetree_mode_schedule_hash": "<hash>",
    "profile_revision": "<revision>",
    "declared_parameters": { "DP-1": { "value": "10 W", "status": "proposed" } }
  },
  "workload":    { "member": "M-vi", "transition": "T-4", "demonstration_set": "n/a" },
  "quality":     { "pass_condition": "<clause unit>", "kl_divergence": "n/a", "top1_agreement": "n/a", "task_set": "n/a" },
  "memory":      { "first_class_bytes": 0, "second_class_bytes": 0, "tau": { "first": 0.0, "second": 0.0 }, "rung": 0, "desktop_pools": [{ "domain": "general", "class": "second", "extent": 0, "occupied": 0 }] },
  "assumptions": { "operating_point": "<per R-11-017>", "mode_power_declared": "<per R-18-004c>", "battery_declared": "<per R-18-004c>" },
  "method":      { "instrument": "<tool>", "revision": "<commit>", "predicate": "<how each count was taken>", "uncertainty": "<range and ground>" },
  "results": [
    { "limit": "PL-1",
      "host_elapsed": "n/a", "target_model_cycles": 0, "fpga_observed": "n/a", "silicon_measured": "n/a" }
  ],
  "app_iteration": "n/a",
  "refusals": [
    { "pool": "<pool>", "landed_on": "<request>", "action": "<ladder action>", "inside_member": false }
  ],
  "verdict":  [ { "limit": "PL-1", "value": "undecided", "decided_by": "R-17-041 with R-11-017", "against_proposed": false } ]
}
```

### Column conventions

- **The four families are four clocks and are never summed, averaged, or converted into one another.** `host_elapsed` is wall-clock on a host, the family Q4's `llama-bench` runs and Q9's build and proof components land in; `target_model_cycles` is worst-case cycles from the timing-annotated Sail model at the revision the manifest names, no wall-clock figure until R-11-017's operating point is selected; `fpga_observed` is a clock reading on an FPGA whose clock is not the target's; `silicon_measured` is a reading on the part. A figure belongs to exactly one family, and a report placing one family's figure in another's column is rejected by [§4](#4-the-gate).
- Not-applicable cells follow the [freeze contract's `n/a` convention](freeze-measurement.md#column-conventions).
- **Every count carries the predicate it was taken with and every figure the revision it was taken at**, the plan's own convention, carried in `method` and `manifest` rather than in prose beside the number.
- **A verdict read against a `proposed` parameter says so**, and such a verdict is a reading and not a gate result until the parameter is ratified.
- **No limit's pass value is copied into the record.** The record names the limit by id and the gate reads the limit from this document, so a limit that moves moves once.

## 4. The gate

Stated as predicates over the record of [§3](#3-the-record), so that a rejection is mechanical and its reason is nameable. As with the freeze gate, it is a gate a person runs, not a continuous-integration gate: none of the three host gates `tools/run.py` runs reads a product record, and an instrument that later runs these predicates enters through [tools/run.py](../../../tools/run.py) under [the tools' conventions](../../../tools/README.md), quarantined while the decision it serves is deferred, exactly as [the freeze instrument](../../../tools/quarantine/README.md) is.

| Id | The gate rejects when | Governing |
| --- | --- | --- |
| PG-1 | a `manifest` field is absent, or the Sail model revision is absent where a `target_model_cycles` column carries a value | R-18-004c; the freeze contract's G-9 |
| PG-2 | a figure in one family is labelled as another, or any cell sums, averages or converts across families, a `host_elapsed` figure entering a target claim being the case Q4's runs make likely | this contract, [§3](#3-the-record) |
| PG-3 | a `verdict` of `pass` or `fail` stands on a wall-clock or deadline limit (PL-1, PL-2, PL-3, PL-7, PL-10's reading side, PL-11's timing side) read from a `target_model_cycles` figure while the manifest records no R-17-041 latency magnitudes or no R-11-017 artifact, a cycle count being no wall-clock figure until an operating point is selected; or read from an `fpga_observed` or `silicon_measured` figure while the `assumptions` block records no R-11-017 operating point; or read from the functional emulator at all, it reaching nothing timed | R-18-004c |
| PG-4 | a `verdict` of `pass` or `fail` stands on PL-4's measured side or on PL-5 with no `silicon_measured` figure, no pre-silicon artifact reaching joules or a junction temperature | R-18-004c |
| PG-5 | a limit is read against a figure [the estimates](../../performance/performance-estimates.md) disclaim as a freeze input, or a declared parameter is filled from an estimates row, which is the bank-count contract's BD-3 refusal applied to this record | this contract, [§2](#2-the-limits); the bank-count contract's BD-3 |
| PG-6 | a member's `pass` stands on a mechanism the register deletes: M-v on a codec block, M-vi on variable refresh, on slack yielded across a confidentiality boundary, on a pool borrowing fixed-tier memory or on an inner timer preempting a member, optional M-vii (when composed) on routed expert fetch across the storage boundary, M-viii on content sniffing or runtime handler registration | R-18-004a's second Accept |
| PG-7 | the `workload` block names a porting target rather than a capability, or names a member outside R-18-004a's seven active members (except optional M-vii when explicitly composed) as floor | R-18-004d |
| PG-8 | a `refusals` entry with `inside_member` true stands beside a `pass` on PL-6, or a ladder action in the run stepped a rung down or hibernated a member the user was using beside a `pass` on PL-2 | R-08-047, R-08-047d, R-12-087 |
| PG-9 | a `verdict` of `pass` on PL-8 stands on a run in which any network was reachable, on which the install it credits was composed on another machine, or on which any rollback or ladder action was not exercised | R-13-027, R-16-008 |
| PG-10 | an explicitly composed optional M-vii run has a `quality` block lacking either comparator, the two being the quantized weight's mean per-token KL divergence from and top-1 agreement with the widest weight of the same model over the declared task set, or the comparator's reference weight is not the same model | this contract, PL-9, DP-4, DP-5 |
| PG-11 | a `verdict` of `pass` or `fail` stands on a limit whose declared parameter is `proposed` without `against_proposed` set, a reading against an unratified value being a reading and not a verdict | this contract, [§2](#2-the-limits) |
| PG-12 | a `memory` block lacks a class's resident bytes, its τ, the rung, or a rostered domain's pool extent and occupancy by class, the demand side of R-18-004b's comparisons being what the record exists to make falsifiable early | R-18-004b, R-08-047a |
| PG-13 | PL-11 claims a complete result without the `app_iteration` identities, cold/reused phase timings, explicit consent wait, concurrent load or transition-memory peaks; or its lifecycle verdict is used to claim its timing side without target evidence | R-14-013h; this contract, PL-11 |
| PG-14 | T-1 and T-4 claim desktop isolation without the [paired launch histories](#launch-order-under-pool-pressure), or build pressure changes another principal's reservations, permitted observations or launch decision | R-14-011d, R-18-036 |

PG-2 prevents a host measurement from supporting a target claim. PG-11 requires readings against proposed envelopes to remain explicitly provisional until the product owner ratifies their parameters.

## 5. Why the gate is disjoint from admission

Security admission and product acceptance establish separate properties. Admission checks the image, manifest, proof objects, whole-program plan, schedule and descriptor enumeration (R-13-011, R-11-017, R-08-010, R-12-024f). The product gate reads measured `results`, `refusals` and `verdict` blocks; it checks proof and plan identities only through the manifest. Passing either check does not imply passing the other.

Production laptop release joins the two verdicts and the physical dossier under [R-18-004f](../../spec.md#r-18-004f). Match the signed profile, image, hardware configuration, operating modes and reservations across the proof and workload records. Match the RTL, netlist and mask identities to the inspected revision and the delivered lot's qualification. Repeat the join after substituting each identity, dropping a reachable DMA path or disabling a protection during the workload. Include the inherited-policy migration, elected disaster save and replacement restore, useful externally provisioned pair, visible-pixels export, cadence test, per-principal reservations and universal guest checks. Pin both endpoints where required, replay the digital layout proof, and bind the two-fault and protected-placement results to the same workload configuration. Only the complete matching dossier may carry a production verdict. A batch can reach a research prototype milestone while that verdict is open.

Consider this hypothetical T-1 run, with no candidate measured:

1. Every compartment has its certificate. The fixed-tier schedule and each desktop principal's envelope are admitted. The focus dispatch bound meets R-18-004a(vi). Both memory classes fit inside `(1 - τ)` of capacity, charging the general and isolated pools in full. The descriptor inventory covers the release's formats, and the seven active members meet their clauses wherever composition decides them.
2. The user starts a video call while a desktop build runs. Fixed-tier audio and camera deadlines hold. R-11-006c's dispatch bound also holds for the currently focused member.
3. The first input during the focus change still waits for the compositor's request, the session manager's forwarding, and the kernel's next dispatch point (R-07-037i). R-11-006c's bound starts with a member already in focus; it does not bound that preceding path. Existing build members can also consume their declared EEVDF lag before the new focus weight takes effect.
4. If the admitted bound leaves no margin for that path, the first response exceeds PL-2. Admission still holds, but product acceptance fails.

The same distinction applies to T-4: the exhaustion ladder can correctly hibernate the least-recently-focused permitted member while disrupting the document the user was about to revisit. At T-3, fetching an object absent from the local store may fail; PL-8 still requires resident composition, admission and boot from a complete local source closure, with the independent holder endorsements available on offline signing tokens.

This is a logical example, not measurement evidence. The contained backend produces finite [kernel](../../../kernel/README.md#finite-compiled-target) and [boot-chain](boot-handoff.md#9-the-target-chain) images, but no complete seven-active-member workload candidate is measured here. Wall-clock clauses still require R-17-041's latency magnitudes and R-11-017's artifact.

## 6. What this document does not decide

- **Instrument implementation:** no tool executes these predicates today. A future instrument enters through [tools/run.py](../../../tools/run.py) under the tool conventions and stays [quarantined](../../../tools/quarantine/README.md) while its decision is deferred.
- **Candidate results:** without measurements, result figures remain `n/a` and verdicts remain `undecided`.
- **Register amendments:** the limits cite existing clauses, the transitions do not fix R-18-004d's demonstration set, and proposed parameters remain unratified. A required clause change must be reported as a register gap.
- **Performance estimates:** this contract supplies no new speed or capacity evidence and changes no estimate.
- **Product choice:** Q10 and the product owner decide whether the measured envelope supports the intended laptop or R-18-004a's fixed-capacity secure-appliance alternative. The proposed envelope supplies comparison values, not that decision.

## 7. Bounded scalar dossier closure reader

Q50a's first checkpoint is a structural, quarantined reader over a scalar
composition fixture. This checkpoint tests a closed join, not proof execution,
signature authentication, silicon qualification, measured laptop performance or
promotion of a generation. The release packaging and admission instruments keep
their existing separate decisions.

The reader receives five independent inputs: a reviewed expectation
and its independently supplied SHA-256, the candidate manifest, the named
configuration artifacts, and the named evidence receipts. The expectation is
not reconstructed from the candidate. All three JSON record kinds carry
`schema_version: 1` and `scope: scalar-dossier-fixture`. Unknown, missing and
duplicate fields are refused.

- The expectation names the digest of each `configuration` artifact: profile,
  roster, source closure, image, checker, schedule, policy, devicetree,
  operating points, reservations, RTL, netlist, mask and lot. It enumerates the
  closed `population` by member, core, endpoint, CPU path, DMA path, transition
  and workload. Empty categories are explicit; the fixture requires at least
  one member, core, endpoint, CPU path, transition and workload. The reviewed
  fixture enables its protections.
- The expectation's `claims` map names each evidence identity, its covered
  subject (population category and identifier, or an auxiliary claim), exact
  direct dependency names, exact assumption names and SHA-256 of the reviewed
  receipt. Each population subject has exactly one claim; every auxiliary claim
  is reached from a population claim by a finite acyclic dependency closure.
- The candidate manifest repeats the exact configuration and population,
  enables the protections, names the reviewed expectation's SHA-256 and
  supplies the claim-to-receipt digest map. The actual configuration artifacts
  and receipts must have exactly those named populations, and each digest is
  computed from the supplied bytes.
- Each receipt independently names its claim, exact configuration, enabled
  protections, direct dependency names and their actual receipt digests,
  exact assumptions, and the verdict `fixture-pass`. Every receipt must match
  its independently reviewed digest. The fixture verdict is not authority to
  accept a production proof or a measurement.

**Check:** accept a nonempty, complete scalar fixture at structural research
tier only. Independently refuse an omitted core, endpoint or reachable DMA
path, changed checker or lot, a workload bound to another configuration,
disabled protections, an extra assumption and a missing or substituted
dependency. Refuse incoherent expectation, evidence or artifact populations,
malformed records and cyclic or orphaned evidence. Altering a candidate
manifest's digests to agree with changed receipt bytes does not establish
independent review. A structural pass always has `production_release: false`.

### Offline trial and evidence reuse

The [trial coordinator](../../../tools/quarantine/release_dossier.py#prepare)
checks a scalar fixture against independently identified staging observations.
It requires the previously admitted image and the final dossier manifest to
match their respective observed digests. The observed configuration, enabled
protections and exercised population must agree with the candidate. The
caller supplies the exact synthetic inputs and proposed workload conditions
whose digests the observation records. The fixture must attest isolation
from the predecessor, synthetic inputs only, and no access to holder secrets,
active grants, persistent production outputs or rollback control. These
checks establish agreement between records. They do not prove isolation.

The caller independently supplies the current accepted fixture root, the
observation digest and the witness checker with its identity. The initial
trial has neither a predecessor root nor a prior receipt. Subsequent trials
bind the observed predecessor to the supplied root and hash the prior receipt
against it. A corrupt or missing receipt refuses reuse and stops preparation.

Every trial checks all structural evidence bytes again. The coordinator then
visits dependencies before their consumers. A reuse key covers the observed
configuration and population, trial conditions and inputs, isolation policy,
checker, reviewed claim including its subject, assumptions and receipt hash,
and each direct dependency's key. Rebinding a subject therefore invalidates
all dependent results even if their receipt bytes are unchanged. A changed
configuration invalidates every result. There is no preservation shortcut.
The predecessor and whole-manifest bindings are checked afresh outside the
keys so an independent claim can survive a sibling's evidence change. A
missing key or mismatch requires successful replay by the supplied checker.
The [controls](../../../tools/quarantine/tests/test_release_dossier.py#cases)
compare the reported replay set with actual callback invocations.

### Atomic publication of a trial receipt

The [host publisher](../../../tools/quarantine/release_dossier.py#promote)
reads the predecessor from a private directory and runs the trial before
acquiring the publication lock. It checks the predecessor again under the
lock, writes and synchronizes a complete sibling file, and requires the
caller to retain the proposed digest alongside the current root. It checks
both files before atomically replacing `current.json`. The published receipt
binds the review, manifest, staging observations, predecessor and every
checked claim key. It always withholds production release.

After an interrupted write, [recovery](../../../tools/quarantine/release_dossier.py#recover)
recognizes only the predecessor or its retained proposal. The caller supplies
both identities independently of the directory and retires the losing choice
after recovery. An abrupt child-process exit immediately before replacement
leaves the predecessor selected. An exit immediately after replacement selects
the complete successor. Each recovered receipt supports a further trial. The
controls also refuse failed synchronization, missing proposal retention,
corrupted receipts and a writer whose predecessor changed during replay.

This exercises process interruption on the host filesystem. Production needs
protected storage for the selection and recovery roots, durability across
power loss, and atomic publication of the actual generation.

Q50a still requires independent authentication, real isolation and
equivalence evidence, and replay of the actual admission, proof, physical,
workload and extension witnesses under [R-18-004f](../../spec.md#r-18-004f).
The fixture callbacks supply no such verdicts. The fixture stays outside
the default check and release loop.
