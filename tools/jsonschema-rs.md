# jsonschema-rs compatibility and migration

FreeHold uses the locked `jsonschema-rs` wheel to check eligible Draft 2020-12
schemas and accept plain JSON values without loading `jsonschema` or
`referencing`. A reader that owns an immutable schema can reuse its compiled
validator. For a mutable schema the adapter looks up the binding by current
contents on every call, so edits to a subschema take effect immediately.
The Python validator handles unsupported inputs and supplies complete
diagnostics after a native rejection. [Shared validator](vos/schema.py) ·
[Locked versions](uv.lock) · [Schema controls](tests/test_schema.py)

## Differences that still matter

The raw binding probes use CPython 3.15, offline references and disabled
format assertions. The strict adapter's Python fallback uses `jsonschema`
4.26.0 with an exact Python `int` type check. The
[Sail configuration reader](vos/config.py) respects the schema's declared
draft, including its handling of whole-valued floats. Both readers resolve
references offline.

| Boundary | Raw Rust 0.68.0 | FreeHold strict adapter |
| --- | --- | --- |
| `type: integer` with `1.0` or `1e0` | Accepts whole-valued floats | Requires an exact decoded `int`. |
| `multipleOf: 0.1` | Accepts `0.3` and `0.5`, rejects `0.35` | Accepts `0.5` and rejects both `0.3` and `0.35` under Python binary float arithmetic. |
| `type: number` with NaN or either infinity | Rejects | Accepts at the schema layer. Readers can reject non-finite values during decoding. |
| `pattern: "a$"` with `"a\n"` and `^\w+$` with `"é"` | Rejects | Uses Python `re.search`, including inside `not` and `propertyNames`. |
| `patternProperties` maps `^\w+$` to `false` and the key is `"é"` | Accepts | Rejects. Matching keys affect both their property constraint and `additionalProperties`. |
| `type: array` with a tuple | Accepts | Requires Python lists. Shared acyclic lists work. |
| Lone surrogate in a Python string or escaped in a schema's `const` | Raises during conversion or schema compilation | A bare `type: string` accepts it. Python checks the exact constant. |
| Draft 7 root with a string `$ref` and sibling `maxLength: 1` | Draft selection ignores the sibling and accepts `"ab"` | The caller binds a Draft 2020-12 root and rejects `"ab"`. |
| Draft 2019-09 object with a child `$recursiveRef` to the root | Rejects an integer child | The caller's Draft 2020-12 validator ignores the older keyword and accepts the child. |
| External `$ref` in a dormant `then` or `else` with a sibling `if` | Fails during construction | Only a reference in a branch the instance reaches must resolve offline. |
| An invalid subschema at an absent property | Construction checks the schema | The caller decides whether to check the whole schema at binding time. |
| Invalid regex in an unused `$defs` entry | Construction can succeed | A requested schema check must reject the invalid pattern. |
| Wrong value type | Reports Rust paths and messages | Preserves Python exception types, paths, wording and error order. The authored helper sorts by JSONPath. |

A bare object schema accepts an integer-keyed dict. Closing that schema with
`additionalProperties: false` rejects the extra key. Draft 2020-12 permits whole-valued
numbers as integers and recommends ECMAScript regex syntax. FreeHold's typed
readers rely on the decoded integer and Python regex policies above. The
focused controls also cover local references, evaluated properties and items,
and large integers. [Draft validation vocabulary](https://json-schema.org/draft/2020-12/draft-bhutton-json-schema-validation-01) ·
[Pinned binding](https://pypi.org/project/jsonschema-rs/0.68.0/)

## Rust-only qualification

The locked wheel includes the
[conditional-reference fix](https://github.com/Stranger6667/jsonschema/pull/2057).
Both validators skip implicit evaluation of `then` and `else` without a sibling
`if`. An explicit reference can still reach either branch by JSON Pointer,
anchor or resource ID. The [reference tests](tests/test_schema.py) compare
both engines on valid and invalid inputs for each route. With an `if`, the
binding can still reject an unreachable external reference at compile time.
Authored schema files reject duplicate members before either engine runs.
The adapter checks Python regex syntax even in unused definitions and delegates
ambiguous cases to Python. It preserves branch selection, numeric semantics
and ordered errors through the fallback. The [hosted comparison](ci/schema_benchmark.py)
binds an independent Python oracle and checks decisions and ordered diagnostics
before timing. Python retirement still requires equivalent behavior without
that fallback and complete hosted census replay. The separate
[release validator](vos/cli/release.py#_validate_sbom) uses Python Draft 7
with the pinned CycloneDX, SPDX and JSF resources. Preserve the
[offline conformance and refusal cases](tests/test_release.py#offline_schema)
when qualifying its replacement.
[Migration contract](../PLAN.md#dependency-review-implementation) ·
[Review inventory](../THIRD-PARTY.md) · [Hosted performance checks](performance.md)

## Published wheel evidence

The [manifest](pyproject.toml) grants 0.68.0 a one-time release cutoff.
Remove the package override on the next refresh. The three-day cooldown
continues to apply to other packages.

Locked, wheel-only CPython 3.15.3 dry runs resolved the default groups on
Windows and glibc Linux, each on x86-64 and ARM64. All groups resolved on
both Linux targets and Windows x86-64. The optional model group's `typos`
pin lacks a Windows ARM64 wheel. These are cross-platform resolution checks.

The downloaded 0.68.0 `cp310-abi3` wheels for those targets matched the SHA-256
digests in the [lock](uv.lock) and the [PyPI publish attestations](https://pypi.org/project/jsonschema-rs/0.68.0/#files).
Each signature verified with its embedded certificate key. The certificates name
the [release workflow](https://github.com/Stranger6667/jsonschema/blob/3694fa1551a1a4cf0a4e9b56487dc239e4efdf23/.github/workflows/python-release.yml)
at `python-v0.68.0` and the reviewed commit `3694fa1551a1a4cf0a4e9b56487dc239e4efdf23`.
The [publish predicate](https://docs.pypi.org/attestations/publish/v1/) identifies
the uploader. Independent certificate-chain and transparency-log verification
and reproducible builds remain outside this check.

## Census boundary

The native census compiles its checked-in schema for positive validation with
external retrieval disabled. Its stdlib reader also handles supplied schemas
and produces diagnostic paths. This reader accepts whole-valued floats for
integer fields. Census replay and performance comparisons use the hosted
workflow. [Census validator](rocq-census/census.py) ·
[Census controls](tests/test_sail_support_census.py) ·
[Hosted census contract](../docs/implementation/contracts/sail-support-census.md#hosted-only-execution)
