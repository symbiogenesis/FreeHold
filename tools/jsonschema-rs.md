# jsonschema-rs compatibility and migration

FreeHold uses the locked `jsonschema-rs` wheel for both outcomes of
`is_valid` on eligible inputs. Tool readers use `findings` for ordered
paths and messages. Ordinary acceptance and supported rejections avoid
loading `jsonschema` and `referencing`. The full `iter_errors` interface
retains Python exception objects for consumers of their detailed context.
A reader that owns an immutable schema can reuse its compiled validator.
For a mutable schema the adapter checks the current contents on every call.
The cache distinguishes strict Draft 2020-12 bindings, including the Ruff
and ty editor schemas, from Sail's draft selection.
[Shared validator](vos/schema.py) ·
[Locked versions](uv.lock) · [Schema controls](tests/test_schema.py)

## Differences that still matter

The raw binding probes use CPython 3.15, offline references and disabled
format assertions. The strict adapter's Python fallback uses `jsonschema`
4.26.0 with an exact Python `int` type check. The
[Sail configuration reader](vos/config.py) respects the schema's declared
draft, including its handling of whole-valued floats. Both readers resolve
references offline.

The compiled path admits finite input floats with magnitude below `2**53`.
Sail and CycloneDX let their draft decide whether a whole-valued float
satisfies an integer constraint. Strict readers select a second compiled
binding only when the instance contains a whole-valued float. Its `type`
callback checks the decoded type inside unions, negation and references.
This leaves `const`, `enum` and `uniqueItems` free to apply numeric equality.
A floating `multipleOf` divisor selects a callback for Python binary division
and an exact ratio check on quotient overflow. Other floating constraints,
nonfinite inputs, larger floats and integers wider than 1023 bits use
`jsonschema`. The integer bound avoids overflow converting to a float.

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
| Wrong value type | Reports Rust paths and messages | Translates the path and message in schema order. The authored helper sorts by JSONPath. |

A bare object schema accepts an integer-keyed dict. Closing that schema with
`additionalProperties: false` rejects the extra key. Draft 2020-12 permits whole-valued
numbers as integers and recommends ECMAScript regex syntax. FreeHold's typed
readers rely on the decoded integer and Python regex policies above. The
focused controls also cover local references, evaluated properties and items,
and large integers. [Draft validation vocabulary](https://json-schema.org/draft/2020-12/draft-bhutton-json-schema-validation-01) ·
[Pinned binding](https://pypi.org/project/jsonschema-rs/0.68.0/)

## Ordered diagnostics

On rejection the [translator](vos/schema_diagnostics.py) walks the native
evaluation path against the original schema and data. This recovers property
and keyword positions, array indices, required-member order and the original
spelling of values. Simple JSON Pointers and the pinned release resources
can be followed in memory. A `propertyNames` error names the enclosing
object and follows key insertion order. For schema-valued
`additionalProperties`, the translator reproduces Python's set traversal
using every extra key, including valid members. [Differential tests](tests/test_schema_diagnostics.py)
vary the hash seed and reverse the native error stream.

For `minContains` and `unevaluatedItems`, the binding can omit which
items matched or failed. When needed the reader requests a detailed
evaluation once and looks up indices by both evaluation path and instance
path. This preserves the original key order even for equal objects.
The [nested controls](tests/test_schema.py#_nested_readers) exercise calibration,
device registers, proof readings and development tools with both legacy
imports blocked.

If a path, message or set of findings is ambiguous, the shared reader
replays the entire instance through `jsonschema`. This includes dynamic
references, grouped `items: false` errors and failed extra properties
beside `unevaluatedProperties`. A failed reference or conditional branch
can also leave different items marked as evaluated. In Draft 2019-09,
even acceptance can differ. With `contains: {type: integer}` and
`unevaluatedItems: false`, Python accepts `[1]` and Rust rejects it.
Sail uses Python for that draft's unevaluated keywords.
[Draft and branch controls](tests/test_schema.py#_evaluated_members) ·
[Tracked schema controls](tests/test_schema.py#_tracked_schemas)

## Rust-only qualification

The locked wheel includes the
[conditional-reference fix](https://github.com/Stranger6667/jsonschema/pull/2057).
Both validators skip implicit evaluation of `then` and `else` without a sibling
`if`. An explicit reference can still reach either branch by JSON Pointer,
anchor or resource ID. The [reference tests](tests/test_schema.py) compare
both engines on valid and invalid inputs for each route. With an `if`, the
binding can still reject an unreachable external reference at compile time.
The [0.68.0 release](https://github.com/Stranger6667/jsonschema/releases/tag/python-v0.68.0)
checks references under a lone `if` and resolves dynamic references to
relative resource IDs ending in a slash. The controls check both cases.
Authored schema files reject duplicate members before either engine runs.
The adapter checks Python regex syntax even in unused definitions. Schemas
with `patternProperties`, mixed drafts or unresolved dormant references can
still require Python. The [hosted comparison](ci/schema_benchmark.py) binds
an independent Python oracle and checks decisions, diagnostic order and
which engine supplied the findings before timing. Python retirement still
requires equivalent behavior without the fallback and complete hosted census
replay.

The [release validator](vos/cli/release.py#_validate_sbom) checks the pinned
CycloneDX, SPDX and JSF bytes before binding a Rust Draft 7 registry.
Registry construction refuses retrieval and validation runs offline with
format checks disabled. This reader validates only the release producer's
plain JSON and has no Python validator fallback. It refuses unsupported
producer data and retains the native path and message if a rejection
cannot be translated. The [release controls](tests/test_release.py) cover
emission, checking, malformed output, resource digests and missing references.
[Migration contract](../PLAN.md#dependency-review-implementation) ·
[Review inventory](../THIRD-PARTY.md) · [Hosted performance checks](performance.md)

### Upstream API fit

The following proposals describe possible simplifications beyond the locked wheel.

* [Type predicates](https://github.com/Stranger6667/jsonschema/pull/2540)
  would let strict readers narrow only `integer`. The controls must retain
  `number` as an alternative for `1.0` and leave Sail's draft policy intact.
* [Duplicate rejection](https://github.com/Stranger6667/jsonschema/pull/2539)
  applies to schema text. Readers also need the original object for
  diagnostics, and duplicates disappear once a mapping has been constructed.
  Keep the [shared decoder](vos/jsonutil.py#unique_object) at that boundary.
* [JSONPath](https://github.com/Stranger6667/jsonschema/pull/2538) would
  supply a path for native errors. Compare escaping for control characters
  and parent paths for false subschemas before replacing the local formatter.
  Keyword order and message text remain separate obligations.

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
