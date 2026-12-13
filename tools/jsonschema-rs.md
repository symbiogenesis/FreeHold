# jsonschema-rs compatibility and migration

VerifiedOS uses the locked `jsonschema-rs` wheel for eligible positive
checks against owned Draft 2020-12 schema snapshots. The shared Python validator
owns caller-supplied schemas and complete diagnostics. Limiting the shortcut
to an owned snapshot lets edits to a caller's subschema take effect without
mixing decisions from two versions of the schema. [Shared validator](vos/schema.py) ·
[Locked versions](uv.lock) · [Schema controls](tests/test_schema.py)

## Differences that still matter

The raw binding probes use CPython 3.15, offline references and disabled
format assertions. The shared validator uses `jsonschema` 4.26.0 with an
exact Python `int` type check.

| Boundary | Raw Rust 0.65.0 | VerifiedOS behavior |
| --- | --- | --- |
| `type: integer` with `1.0` or `1e0` | Accepts whole-valued floats | Requires an exact decoded `int`. |
| `multipleOf: 0.1` with `0.3` | Accepts | Preserves the locked Python implementation's binary float decision. |
| `type: number` with `float("nan")` | Rejects | Accepts at the schema layer. Readers can reject non-finite values during decoding. |
| `pattern: "a$"` with `"a\n"` and `^\w+$` with `"é"` | Rejects | Uses Python `re.search`, including inside `not` and `propertyNames`. |
| `patternProperties` maps `^\w+$` to `false` and the key is `"é"` | Accepts | Rejects. Matching keys affect both their property constraint and `additionalProperties`. |
| `type: array` with a tuple | Accepts | Requires Python lists. Shared acyclic lists work. |
| Lone surrogate in a Python string | Raises during conversion | A bare `type: string` accepts it. |
| External `$ref` in a dormant `then` or `else` with a sibling `if` | Fails during construction | Only a reference in a branch the instance reaches must resolve offline. |
| An invalid subschema at an absent property | Construction checks the schema | The caller decides whether to check the whole schema at binding time. |
| Wrong value type | Reports Rust paths and messages | Preserves Python exception types, paths, wording and error order. The authored helper sorts by JSONPath. |

A bare object schema accepts an integer-keyed dict. Schemas that
evaluate keys still need separate coverage. Draft 2020-12 permits whole-valued
numbers as integers and recommends ECMAScript regex syntax. VerifiedOS's typed
readers rely on the decoded integer and Python regex policies above. The
focused controls also cover local references, evaluated properties and items,
and large integers. [Draft validation vocabulary](https://json-schema.org/draft/2020-12/draft-bhutton-json-schema-validation-01) ·
[Pinned binding](https://pypi.org/project/jsonschema-rs/0.65.0/)

## Rust-only qualification

The locked wheel includes the
[conditional-reference fix](https://github.com/Stranger6667/jsonschema/pull/2057).
Both validators ignore `then` and `else` without a sibling `if`. With an `if`,
the binding can still reject an unreachable external reference at compile time.
Branch selection, schema checking, Python numeric and regex policies, and
diagnostics still require caller-level qualification. Authored schema files reject duplicate
members before either engine runs. The lock checks distribution hashes, and
the dependency review records the release license and wheel metadata.
[Migration contract](../PLAN.md#dependency-review-implementation) ·
[Review inventory](../THIRD-PARTY.md) · [Hosted performance checks](performance.md)

## Census boundary

The native census compiles its checked-in schema for positive validation with
external retrieval disabled. Its stdlib reader also handles supplied schemas
and produces diagnostic paths. This reader accepts whole-valued floats for
integer fields. Census replay and performance comparisons use the hosted
workflow. [Census validator](rocq-census/census.py) ·
[Census controls](tests/test_sail_support_census.py) ·
[Hosted census contract](../docs/implementation/contracts/sail-support-census.md#hosted-only-execution)
