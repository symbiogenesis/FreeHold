# SPDX-License-Identifier: Apache-2.0
"""Check groups executed by [check.py](../../check.py#run).

Each module in `GROUPS` owns one `=== <group> ===` heading and the `K-nn` rules bound
to that group in [check-registry.json](../../check-registry.json). `GROUPS` is ordered by
data dependency: earlier groups populate [`Context`](#Context) fields (`fixed`, `quantities`,
`floors`, `shared`, `proof_reading`) read by later groups. In particular,
[`generated`](generated.py#run) runs first so downstream groups read the settled Sail
bundle and generated artifacts.

The [`counts`](counts.py#run) group delegates its metric families to the internal
`counts_*.py` helper modules in this package.

To add a rule, implement its check, declare its metadata in
[check-registry.json](../../check-registry.json), regenerate
[check-rules.md](../../check-rules.md), and add a mutant in
[vos/cli/selftest.py](../cli/selftest.py) (see
[tools/README.md](../../README.md#adding-a-rule-to-the-checker)).
"""

from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vos import proofcites, retained, timings
from vos.corpus import Corpus
from vos.register import Artifacts, Register
from vos.report import Reporter

if TYPE_CHECKING:
    from vos.checkregistry import Registry


@dataclass
class Context:
    """Shared state and intermediate results passed across check groups in a single run."""

    root: Path
    corpus: Corpus
    requirements: Register
    artifacts: Artifacts
    reporter: Reporter
    fix: bool = False
    target_rule: str | None = None
    clock: timings.Clock = field(default_factory=timings.Clock)
    registry: Registry | None = None
    registry_faults: list[str] = field(default_factory=list)
    decisions_before_group: int = 0
    findings_before_group: int = 0

    # Rewritten file texts held in memory so later groups read repaired content
    # before `--fix` flushes changes to disk at the end of the run.
    fixed: dict[str, str] = field(default_factory=dict)

    # Cross-group state populated by earlier groups and consumed by later ones.
    quantities: dict[str, int] = field(default_factory=dict)  # quantity -> value
    floors: dict[str, int] = field(default_factory=dict)     # enumeration -> its size
    shared: dict[str, Any] = field(default_factory=dict)
    proof_reading: proofcites.ParseCache = field(default_factory=proofcites.ParseCache)

    @cached_property
    def citation_window(self) -> tuple[list[tuple[str, str]], list[str]]:
        """Share model texts and read errors between the citation and pin checks."""
        from .counts_model import citation_window

        return citation_window(self)

    @cached_property
    def archives(self) -> retained.Cache:
        """Only a full run shares archive facts across glyph, pin and lineage checks."""
        return retained.Cache(shared=self.target_rule is None)

    def text(self, name: str) -> str:
        """Return a document's current text, preferring any in-memory repair in `fixed`."""
        if name in self.fixed:
            return self.fixed[name]
        doc = self.corpus.get(name)
        return doc.raw if doc else ""


# Import check modules after defining `Context` to avoid circular-import errors.
from . import (  # noqa: E402
    bindings,
    citations,
    compounds,
    confers,
    consttab,
    coread,
    costated,
    counts,
    differential,
    estimates,
    extraction,
    findings,
    floors,
    generated,
    glyphs,
    headers,
    instructions,
    instruments,
    interims,
    keccak,
    ledger,
    links,
    marks,
    meta,
    names,
    pins,
    ring,
    tables,
    traces,
    views,
)

GROUPS = [
    generated,
    ring,
    traces,
    coread,
    extraction,
    names,
    links,
    views,
    confers,
    bindings,
    keccak,
    consttab,
    citations,
    ledger,
    counts,
    compounds,
    estimates,
    differential,
    findings,
    costated,
    tables,
    glyphs,
    marks,
    pins,
    interims,
    headers,
    instruments,
    instructions,
    floors,
    meta,
]

# Direct prerequisite groups for each group in `GROUPS` (cross-group reads on `Context`).
GROUP_DEPS: dict[str, tuple[str, ...]] = {
    "generated": (),
    "ring": (),
    "traces": (),
    "coread": (),
    "extraction": (),
    "names": (),
    "links": (),
    "views": (),
    "confers": (),
    "bindings": (),
    "keccak": (),
    "consttab": (),
    "citations": (),
    "ledger": (),
    "counts": ("generated", "views", "confers"),
    "compounds": (),
    "estimates": (),
    "differential": (),
    "findings": (),
    "costated": (),
    "tables": (),
    "glyphs": (),
    "marks": (),
    "pins": (),
    "interims": (),
    "headers": (),
    "instruments": (),
    "instructions": (),
    "floors": (
        "generated",
        "links",
        "views",
        "confers",
        "bindings",
        "counts",
        "compounds",
        "estimates",
        "differential",
        "findings",
        "marks",
        "pins",
    ),
    "meta": (),
}

# Rules within a multi-rule group whose direct group dependencies are narrower than
# the full group's `GROUP_DEPS` entry (used when `Context.target_rule` filters that group).
RULE_DEPS: dict[str, tuple[str, ...]] = {
    "K-46": ("counts", "findings"),
    "K-48": (),
    "K-55": (),
}


def group_closure(target_group: str, only_rule: str | None = None) -> set[str]:
    """Return `target_group` and all transitive prerequisite groups needed to decide `only_rule`."""
    needed: set[str] = {target_group}
    queue = list(RULE_DEPS[only_rule] if only_rule in RULE_DEPS else GROUP_DEPS.get(target_group, ()))
    while queue:
        dep = queue.pop()
        if dep in needed:
            continue
        needed.add(dep)
        queue.extend(GROUP_DEPS.get(dep, ()))
    return needed
