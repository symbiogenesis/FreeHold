# Constraints on the shared block size <a id="the-welded-block-size-its-constraint-set-and-the-shape-of-an-answer"></a>

The final freeze requires an interval of block sizes that fits both classes of memory (R-15-014a, item vii). The model constrains the candidates. Choosing a size still requires measured SRAM and deck geometries, instruction timings, a schedule and the bank count.

## How to read this

R-15-007q ties the tag group to the naturally aligned cache-block operation (CBO) unit. This **welded block size** applies to `cbo.zero`, `cloadtags`, `creclaim` and `cbo.scrub` together. The [image measurement contract](../implementation/contracts/freeze-measurement.md#10-what-this-contract-does-not-decide-and-what-it-owes-elsewhere) excludes geometry decisions.

## 1. Where the parameter lives

The model and the composition declare the block size independently. K-57 compares both declarations with the harness, configuration template and RTL, then checks the result against the [candidate set](#3-the-constraints).

| Site | What it writes | Role |
| --- | --- | --- |
| [`core/cap_format.sail`](../../model/model/core/cap_format.sail) | `log2_cap_block_size`, and `caps_per_block` derived from it and the granule | the model's declaration, beside the granule it is a multiple of |
| [`config/verifiedos.json`](../../model/config/verifiedos.json) | `platform.cache_block_size_exp` | the frozen profile's own composition |
| [`config/config.json.in`](../../model/config/config.json.in) | `platform.cache_block_size_exp` | template for the test matrix |
| [`unit_tests/test_cheri_insts.sail`](../../model/model/unit_tests/test_cheri_insts.sail) | `caps_per_block` as a literal | the harness's transcription of the group width |
| [`vos_cheri_pkg.sv`](../../rtl/vos_cheri_pkg.sv) | `Log2CapBlockSize` | the authored RTL's transcription, and the one site outside the model |
| [`core/platform_config.sail`](../../model/model/core/platform_config.sail) | `range(0, 12)` | legal range for the exponent |

[`cbo.zero`](../../model/model/extensions/Zicboz/zicboz_insts.sail) uses the configured size for a single write. [`cloadtags` and `creclaim`](../../model/model/extensions/CHERI/cheri_insts.sail) visit each granule and return `bits(caps_per_block)`. [`cbo.scrub`](../../model/model/extensions/platform/cbo_scrub.sail) checks every codeword for ECC errors. The tag operations and scrub assert that the configured size matches the model.

The attested devicetree publishes the size. The configuration validator rejects a `Zic64b` composition unless the exponent is six.

## 2. The candidate space

The block size in bytes is two raised to the configured exponent. The exponent's upper bound keeps the single `cbo.zero` write within `max_mem_access`.

## 3. The constraints

A `derivable` constraint can be evaluated now. An `owed` constraint needs the input named in its status column.

| Id | Constraint | Ground | Status |
| --- | --- | --- | --- |
| C1 | the block is a power of two | both declarations are exponents | derivable |
| C2 | the block is a whole number of capability granules | R-15-203, R-15-247a | derivable |
| C3 | the group fits an integer register: `caps_per_block` at most XLEN | R-15-007q, R-15-002a | derivable |
| C4 | the block is at most `max_mem_access` | the single-write allocation; subsumed by C3 | derivable |
| C5 | the block is a whole number of ECC codewords at the selected payload | R-15-181, R-15-181a, R-15-182 | derivable |
| C6 | each granule has its own revocation bit or lies outside the covered union. Covered intervals retain their declared alignment | R-08-005a, R-15-007s | derivable |
| C7 | the block covers whole first-class SRAM macro rows with no partial row | R-15-014a (vii) | owed, no planned source |
| C8 | the block covers whole second-class deck rows within one page | R-15-014a (vii), R-15-247 | owed to R5 |
| C9 | the block's single-access sense width is realizable on the second class | R-15-181a's fallback clause, R-15-247m | owed to R5 |
| C10 | the per-block latency of each of the four instructions is inside its slot | R-15-182, R-15-177a | owed to R-17-041's magnitudes, the M1 schedule |
| C11 | the sweep's preemption granularity survives the block width | R-08-007, R-08-007b | owed to R-17-041's magnitudes, the M1 schedule |
| C12 | the block is consistent with the frozen per-class bank count | R-15-247p | owed to R5, the freeze's second act |

**Upper bound (C3).** Each tag occupies one bit in the integer result of `cloadtags` or `creclaim`. A group wider than XLEN granules fails type checking. K-57 checks the byte ceiling in R-15-007q against XLEN times the granule size. This also satisfies C4.

**Lower bound (C5).** Each block must hold at least one ECC codeword. The payload spans whole granules, satisfying C2. With the primary payload in R-15-181a, **the block is 32, 64, 128, 256, or 512 bytes**, which is 4, 8, 16, 32, or 64 granules. K-57 checks this set. Recompute it if the fallback payload is selected.

**Revocation (C6).** Crossing an interval boundary excludes no candidate. `creclaim` checks one granule at a time, using a bit only where the bitmap covers the granule. Revisit C6 if the bitmap ever uses a coarser unit.

**Timing and banks (C10–C12).** The [timing model](../../model/model/core/timing.sail) identifies all four operations, but C10 and C11 need their measured latencies and the M1 schedule. C12 depends on the [bank-count search](bank-count-dse-contract.md) and R5 measurements.

## 4. Why one parameter answers to two geometries

All four instructions reach both memory classes (R-15-247s). A size that fits whole SRAM rows may split a deck row or cross a page. Even if each geometry admits some candidate, their intersection can be empty. Evaluate C7 and C8 separately before combining the results.

## 5. The shape of an answer

For each pair of geometries, report the interval of C1–C6 candidates that also satisfy C7–C9.

| First-class macro geometry | Second-class deck row and page geometry | Feasible interval |
| --- | --- | --- |
| not authored | not authored | n/a |

Both inputs are missing. R4 defines the [deck measurements](second-class-macro-architecture.md#5-the-measurands) that R5 must supply for C8 and C9. R-15-247m requires qualification before using density figures. Neither milestone supplies the first-class SRAM geometry for C7.

## 6. What makes an answer inadmissible

| Id | The refusal |
| --- | --- |
| BG-1 | a single recommendation in place of the feasible interval |
| BG-2 | an interval based on first-class rows alone |
| BG-3 | use of second-class geometry or density while the class is unqualified |
| BG-4 | a candidate outside the C1–C6 set |
| BG-5 | a freeze report attributing the block size to image measurements |

## 7. Final selection <a id="7-what-this-document-is-not"></a>

The final freeze selects the block size and per-class bank counts together (R-15-014a, items vii and viii). Making either permanent earlier requires an amendment and renewed review under R-18-034.
