# Copyright and Licensing

Copyright 2026 Edward Miller.

*Three licenses govern this repository, one per kind of content, and every original tracked path falls under exactly one of them. Where this document and a license file disagree, the license file wins. [THIRD-PARTY.md](THIRD-PARTY.md) carries everything somebody else wrote and the terms it arrives under.*

## The map

| Path | License | Ground |
| --- | --- | --- |
| Every original `.md` file outside `model/`, including [docs/](docs/) and [README.md](README.md), except the license texts named below | `CC-BY-4.0`, in [LICENSE-docs.md](LICENSE-docs.md) | The prose is a specification meant to be cited, quoted, and inherited, and a document license says what a software license only gestures at. It is the license the RISC-V specifications themselves carry. |
| Every non-Markdown original file outside `model/`, including [tools/](tools/), [proofs/](proofs/) and [rtl/](rtl/) | `Apache-2.0`, in [LICENSE.md](LICENSE.md) | The patent grant is the reason rather than a side effect: this repository specifies a bespoke instruction set, a bespoke capability format, and bespoke block instructions, and an implementer of any of them is owed an explicit grant. |
| [model/](model/) | `BSD-2-Clause`, in [model/LICENCE](model/LICENCE) | The curated tree is a derivative of the upstream Sail model and stays on upstream's terms, so a repair found here can go back upstream without a license negotiation. Modifications made here are offered on the same terms. |
| `model/dependencies/` | each component's own, per [THIRD-PARTY.md](THIRD-PARTY.md) | Some components are vendored verbatim with their license files beside them. The rest are `FetchContent` declarations pinned to a content hash: the license file is tracked, the code is not, and it arrives from its own upstream when somebody configures a build. |
| `upstream/` | not redistributed here | Submodule gitlinks: a URL and a commit hash, never the code. What a clone fetches from them answers to its own repository. |
| [CycloneDX schemas and license](tools/cyclonedx/) | `Apache-2.0` in [the upstream license](tools/cyclonedx/LICENSE.md) | Verbatim schema data and license for offline release validation. [Provenance](THIRD-PARTY.md#vendored-and-redistributed-here) |
| [Planner policy](tools/vos/planner/) and [guest bridges](tools/memory-planner/native/) | `Apache-2.0` in [LICENSE.md](LICENSE.md) | Adapted from [ArenaPlan](THIRD-PARTY.md#optional-static-memory-research-tools) for FreeHold. [Attribution](tools/memory-planner/PLANNER-NOTICE.md) |
| [ArenaPlan contract](proofs/MemoryPlannerContracts.v), [resource](proofs/MemoryPlannerResources.v) and [encoding](proofs/MemoryPlannerCertificates.v) proofs | `Apache-2.0` in [LICENSE.md](LICENSE.md) | ArenaPlan sources with FreeHold-generated requirement manifests. [Attribution](tools/memory-planner/NOTICE.md) |
| `tools/sail-lsp/dependency-refresh.patch` | `BSD-2-Clause`, in [SAIL-LICENSE.md](tools/sail-lsp/SAIL-LICENSE.md) | Patch to the selected upstream Sail server. Its context retains upstream terms and authored modifications are offered on those same terms. |
| [tools/sail-lsp/SAIL-LICENSE.md](tools/sail-lsp/SAIL-LICENSE.md) | the upstream instrument's own terms | Verbatim Sail license and copyright notice retained beside the patch. |
| [tools/vos/floordiv.py](tools/vos/floordiv.py) | `Apache-2.0` for the authored Python adaptation; upstream portions retain `MIT` | The adaptation is distributed under MIT's sublicensing permission with Ben Joffe's copyright and the full upstream notice retained in [tools/fast-floordiv/LICENSE.md](tools/fast-floordiv/LICENSE.md). |
| [tools/fast-floordiv/LICENSE.md](tools/fast-floordiv/LICENSE.md) | the upstream instrument's own terms | Verbatim MIT license and copyright notice for the constant floor-division reference. |
| `docs/implementation/retained-evidence/root/build/lane-q35g-20261003/q35g/coq-sail-reals-eqdep.patch` | `BSD-2-Clause`, in coq-sail's retained `LICENSE` beside it | Q35g's diff to `rocq-sail-stdpp` 0.20.3, held as evidence. Its context retains upstream terms and authored modifications are offered on those same terms. |
| `docs/implementation/retained-evidence/root/build/lane-q35g-20261003/q35g/sail-rocq-real-import.patch` | `BSD-2-Clause`, in [SAIL-LICENSE.md](tools/sail-lsp/SAIL-LICENSE.md) | Q35g's diff to Sail's Rocq backend, held as evidence. Its context retains upstream terms and authored modifications are offered on those same terms. |
| `docs/implementation/retained-evidence/root/build/lane-q35g-20261003/tagtree/LICENSE` | the upstream library's own terms | Verbatim coq-sail 0.20.3 license and copyright notice retained for the library diff. |
| `docs/implementation/retained-evidence/q35n-20261013/sail-support-strict.patch`, `freeze/*.txt`, `freeze/*.txt.gz` and `rocq-sail-stdpp.opam` beneath that bundle | `BSD-2-Clause`, in that bundle's `Sail-Support-LICENSE` | Syntax-only changes, printed upstream declarations and verbatim package metadata from coq-sail 0.20.3. Authored modifications are offered on the upstream terms. |
| `docs/implementation/retained-evidence/q35n-20261013/Sail-Support-LICENSE` | the upstream library's own terms | Verbatim coq-sail 0.20.3 license and copyright notice accompanying the source-derived evidence. |
| `tools/rocq-census/Sail-Support-LICENSE.md` | the upstream library's own terms | Verbatim coq-sail notice accompanying the retained constructor-based metadata. |
| `docs/implementation/retained-evidence/reuse-wire-tags-20261023/canonical-tag-outcomes.patch`, `binding-reading.txt`, `bindings.v.txt`, `bindings_types.v.txt`, `baseline-interface-reading.txt`, `candidate-interface-reading.txt` and `interface-reading.diff` beneath that bundle | `BSD-2-Clause`, in that bundle's `Sail-Support-LICENSE`, `Model-LICENSE`, `CHERI-LICENSE` and `Sail-LICENSE` | Isolated coq-sail tag-outcome extension, unchanged model-derived reproducer outputs and printed interface readings. Authored support modifications are offered on the upstream terms; the original interpreter and controls retain their Apache-2.0 marks. |
| `docs/implementation/retained-evidence/reuse-wire-tags-20261023/Sail-Support-LICENSE`, `Model-LICENSE`, `CHERI-LICENSE` and `Sail-LICENSE` beneath that bundle | the upstreams' own terms | Verbatim paired support, model, CHERI and Sail notices accompanying the isolated tag candidate. |
| `docs/implementation/retained-evidence/close3-q35p-20261013/bindings.sail.txt`, `bindings.v.txt` and `bindings_types.v.txt` | `BSD-2-Clause`, in that bundle's `Model-LICENSE`, `CHERI-LICENSE` and `Sail-LICENSE` | Minimal model-derived reproducer and its unchanged generated outputs. Authored scaffolding is offered on the same terms; the complete canonical term remains untracked. |
| `docs/implementation/retained-evidence/close3-q35p-20261013/outcome-algebra.txt`, `outcome-bindings.txt`, `data-outcomes.txt` and `state-tags.txt` | `BSD-2-Clause`, in that bundle's `Sail-Support-LICENSE` | Source excerpts from paired coq-sail 0.20.3 identifying the canonical outcome and state interfaces. |
| `docs/implementation/retained-evidence/close3-q35p-20261013/emulator-outcome-callers.txt`, `emulator-write-callers.txt` and `runtime-tags.txt` | `BSD-2-Clause`, in that bundle's `Sail-LICENSE` | Source excerpts from the locked Sail library and runtime identifying existing memory and tag behavior. |
| `docs/implementation/retained-evidence/close3-q35p-20261013/Model-LICENSE`, `CHERI-LICENSE`, `Sail-LICENSE` and `Sail-Support-LICENSE` | the upstreams' own terms | Verbatim model, CHERI, Sail and paired support notices accompanying the semantic refusal evidence. |
| `docs/implementation/retained-evidence/q35o-scope-20261023/sail-emission-syntax.patch`, `frozen-baseline.json.gz` and `frozen-candidate.json.gz` | `BSD-2-Clause`, in that bundle's `LICENSE.sail` | Private Sail backend syntax changes and printed generated declarations. Authored backend modifications are offered on the same terms. |
| `docs/implementation/retained-evidence/q35o-scope-20261023/canonical-imports.txt` | `BSD-2-Clause`, in that bundle's `LICENSE.model` and `LICENSE.sail` | Imports-only fragment of the generated canonical output; complete generated files remain untracked. |
| `docs/implementation/retained-evidence/q35o-scope-20261023/LICENSE.model` and `LICENSE.sail` | the upstreams' own terms | Verbatim model and Sail notices accompanying the scoped-notation evidence. |
| [LICENSE.md](LICENSE.md), [LICENSE-docs.md](LICENSE-docs.md) | the stewards' own terms | Verbatim license texts. Apache's appendix placeholder is filled in as Apache's own instructions direct; nothing else is changed in either file. |

Apply the map by path and extension. The specific rows for upstream patches and
licenses take precedence over the general rows for original files. A `.lock`
file records the package names, versions, sources and checksums selected by a
resolver. Each listed package keeps its own license terms. Examples include
[tools/sail-isla/isla.Cargo.lock](tools/sail-isla/isla.Cargo.lock), upstream
Isla's Cargo-generated lock, and
[tools/memory-planner/idealloc.Cargo.lock](tools/memory-planner/idealloc.Cargo.lock),
idealloc's Cargo-generated lock, each with reviewed package-version and checksum
overrides that preserve its upstream dependency graph.

A full frozen opam snapshot can embed upstream patch bytes as extra files. Those
bytes retain their upstream terms; Q35n's standalone hosted snapshot carries its
BSD-2-Clause patches and the exact `Sail-Support-LICENSE` together. This exception
does not make the resolver's remaining metadata authored source.

## Marking a new file

Every original file whose kind can carry a comment opens with an SPDX line, in that kind's own comment syntax:

```text
# SPDX-License-Identifier: Apache-2.0
```

[The mark checker](tools/vos/checks/marks.py) requires exactly one fenced
declaration here. The identifier must agree with the [MarkGuard policy](licensing.toml).
K-52 requires the correct comment within the first five lines of each markable
file and rejects conflicting SPDX license declarations. K-53 rejects unknown
file kinds and unused rulings. Neither rule writes license marks.

FreeHold uses MarkGuard's `marks` mode. The [map above](#the-map) and
[third-party record](THIRD-PARTY.md) govern each file's terms. The check makes
no repository-wide REUSE compliance claim. [Commands and scope](tools/README.md#licensing-checks)

These kinds carry no mark:

| Kind | Ground |
| --- | --- |
| `.md` | The map above already reaches it by path. |
| `.json` and `.json.archive.gz` | JSON admits no comment. Archives preserve the original JSON bytes. |
| `.lock` | Resolver-generated dependency metadata rather than authored content; the resolver regenerates it without authored headers. |
| `.patch` | A diff's bytes are its meaning, and a prepended line breaks the hunks it names. |
| `.gitattributes`, `.gitignore`, `.gitmodules` | Git's own configuration rather than authored content. |

Files under `model/` keep their existing headers. A new file authored there
takes the upstream BSD-2-Clause header its neighbours carry. Retained evidence
under `docs/implementation/retained-evidence/` preserves the exact cited bytes.
The opening check excludes both trees. Git submodules are separate projects.

## Terms this tree does not carry

No tracked file is subject to a reciprocal or non-commercial term. That is a property of today's tree rather than a standing guarantee, and the [implementation plan](PLAN.md)'s milestone gates are what preserve it: an upstream's license is read at the milestone that would incorporate it, never at release.

Three planned upstreams carry terms that would decide what the composed system could be licensed as, and all three calls are taken without moving a row of the map. The verified compiler and the control-plane compiler are **contained**: each is a build-time producer this repository never redistributes, so its non-commercial term reaches nothing offered here. The kernel specification is **authored instead**: no `GPL-2.0-only` object is translated, that being the one term of the three that would have reached the shipped image, and a derivation once written is not undone by a later decision. [THIRD-PARTY.md](THIRD-PARTY.md) quotes each instrument, and what containment costs is recorded at the milestones that spend it.

The no-copyleft property is the *tree*'s and not every build artifact's: the golden-model emulator links against GMP, offered as `LGPL-3.0-or-later OR GPL-2.0-or-later`, which makes that executable a Combined Work whose conditions attach on conveyance. [THIRD-PARTY.md](THIRD-PARTY.md) states what those conditions are and when they would be engaged.
