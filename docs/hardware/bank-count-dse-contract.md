# Choosing the second-class bank count <a id="the-per-class-bank-count-what-decides-it-and-what-it-is-waiting-on"></a>

The [bank-count search](../spec.md#r-15-247p) rejects candidates that exceed the voltage-droop limit or miss a release bandwidth floor. Among feasible candidates, compare bandwidth above the floors, read energy per bit and array capacity. The current sweep can check schedule arithmetic only. **No candidate is admitted.**

## How to read this

The final freeze sets the bank count for each memory class from measured macro geometry (R-15-014a, item viii). This search covers the second class, which uses gain cells (R-15-247n). The [image measurement contract](../implementation/contracts/freeze-measurement.md#10-what-this-contract-does-not-decide-and-what-it-owes-elsewhere) excludes both bank counts.

R-15-108 distinguishes how many banks each class has from which islands own them. The static memory plan places objects within the assigned banks and cannot change that assignment (R-15-228a).

## 1. Bank assignment and candidates <a id="1-the-knob"></a>

Composition binds whole second-class banks to each island and fixes the count (R-15-247p). Address interleaving stays within that binding throughout execution. The Sail sequencer reads the configured count to calculate maintenance phases. [Memory sequencer](../../model/model/sys/memory_sequencer.sail)

When evaluating a bank assignment on a realized stack, apply R-15-184's qualified disturbance envelope to adjacent banks and decks assigned to different domains. Recompute usable payload and sustained island grants after any placement exclusions. The arithmetic count sweep has no physical adjacency or coupling inputs. [Qualification protocol](macro-qualification-protocol.md#sigma_disturb)

The configuration declares **4096 banks** for the unqualified second-class emulator region. The [quarantined K-58 check](../../tools/quarantine/checks/banks.py) compares this declaration with the configuration. The candidate set is **64 through 65536** banks, testing powers of two including the emulator count. The upper endpoint exceeds the [Sail type's range](../../model/model/core/memory_class.sail) and tests only the arithmetic. A composition requires a representable count and R-15-247m qualification.

## 2. What prunes, and what ranks

| Symbol | Quantity | Role | Source | Status |
| --- | --- | --- | --- | --- |
| `I_bank_peak` | peak activation current of one bank | prunes | R-15-189i's power vectors, R5 | pending |
| `I_pdn_max` | the delivery network's simultaneous-on ceiling | prunes | R-15-189i's provisioning, R5 | pending |
| `W_bank` | per-bank transfer width | tests floors and ranks | M0.8's class parameterization | pending |
| `s_island` | an island's TDM slot share | tests floors and ranks | the M1 schedule | pending |
| `C_bl_per_row` | bitline capacitance per row | ranks | R-15-247m, R5 | pending |
| `split_cycle_critical` | how much of the roster's working set is cycle-critical | ranks | the whole-program plan over R-15-247s's two lists, M1.9 | pending |
| `tag_ecc_share` | the tag plane and its DECTED code as a share of the array | ranks | R-15-247a | stated |

**Droop admission.** Evaluate the scheduled bank activations at the worst corner against the delivery network's provisioned current. The schedule must also satisfy R-15-247g's thermal and power-signature limits. Peak current depends on the macro geometry and the simultaneous activations in the schedule. Both current coefficients are pending, so the sweep supplies no droop verdict.

**Island bandwidth.** The banks assigned to each island, their transfer widths and the island's time slots determine its bandwidth ceiling at composition (R-15-247p, R-15-050). The ceiling rises in whole-bank or whole-macro increments and constrains update admission (R-15-228).

R-18-004b sets separate sustained bandwidth floors for reads on the M-class island and for aggregate reads and writes across all islands under concurrent load. Test both before ranking bandwidth. The floors specify demand. Computing available bandwidth still requires `W_bank` and `s_island`, and meeting the floors cannot substitute for qualification (BD-2).

**Energy and capacity.** Shorter bitlines can reduce read energy per bit in smaller banks, but extra peripheral circuits reduce usable capacity. The energy calculation still needs `C_bl_per_row`. Each 64-bit granule carries one tag bit. The tag plane plus its own DECTED code, some 4.7 to 7.0% of the bulk array at the primary and fallback codeword widths respectively, reduces available payload (R-15-181a, R-15-247a, R-15-203).

## 3. What the arithmetic can decide today

The [bank-count tool](../../tools/quarantine/bank-dse.py) checks that the region divides evenly among banks and that a refresh sweep finishes strictly before the deadline. More banks at the same phase capacity can cause a missed deadline. The tool also reports bank size and mode-exit discharge dwell for later composition checks.

The retention floor determines the refresh deadline. The cold-corner measurement informs the separate power-off [remanence qualification](remanence-threat-decision.md#2-retention-is-not-recoverability). R-15-247c requires reset, sanitization and containment to use confirmed discharge or clearing independently of natural decay.

## 4. The report

The report prints one row per candidate. A separate list names the symbols missing from each coefficient-dependent calculation.

| Reported quantity | Source |
| --- | --- |
| banks | the candidate |
| bank bytes, exact division | quotient and remainder of region bytes divided by bank count |
| refresh phases, sweep cycles, deadline, fits | configured refresh cadence, clock and retention floor |
| discharge dwell | number of discharge phases times the configured cycles per phase |
| droop headroom | `I_bank_peak`, `I_pdn_max` |
| island bandwidth | `W_bank`, `s_island` |
| read energy per bit | `C_bl_per_row` |
| admitted | n/a while droop coefficients are pending |

The residuals list pending and stated symbols and the configuration's qualification flag. The [input table](#2-what-prunes-and-what-ranks) identifies their owners. The verdict counts candidates that pass both arithmetic checks and explains why none is admitted.

## 5. What makes a report inadmissible

| Id | The refusal |
| --- | --- |
| BD-1 | a bank count reported as decided while any symbol above is pending |
| BD-2 | a final count while the second class's `qualified` flag is false (R-15-247m) |
| BD-3 | use of an order-of-magnitude estimate or the [emulator configuration](#1-the-knob) to fill a pending coefficient |
| BD-4 | any trade of droop margin beyond the permitted envelope for bandwidth or energy (R-15-247p) |
| BD-5 | a candidate outside the declared set |
| BD-6 | a freeze report attributing the bank count to image measurements |

## 6. How the roster determines the memory split <a id="6-one-thing-this-document-records-rather-than-settles"></a>

The whole-program plan sums the roster's resident bytes by latency requirement (R-15-247, R-15-247s). That calculation supplies `split_cycle_critical`. Neither the bandwidth targets in R-18-004b nor the bank search determines which data needs first-class latency.
