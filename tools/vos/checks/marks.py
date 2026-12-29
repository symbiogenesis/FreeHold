# SPDX-License-Identifier: Apache-2.0
"""Bind MarkGuard's [policy](../../../licensing.toml) to K-52, K-53 and the K-47 floor.

The [declaration](../../../COPYRIGHT.md#marking-a-new-file) supplies the opening
license. A mark asserts provenance, so even a repair run must leave it to the author.
"""

from typing import TYPE_CHECKING

from vos.corpus import COMPRESSED_EVIDENCE, UNREAD_PREFIX

if TYPE_CHECKING:
    from markguard import Policy

    from . import Context

HEADING = "=== marks: every file that can carry a license mark carries one ==="
LICENSE_MAP = "COPYRIGHT.md"
POLICY = "licensing.toml"
DEPTH = 5


def validate(policy: Policy) -> None:
    """Keep both entry points within the repository's file marking contract."""
    if (policy.mode != "marks" or policy.declaration != LICENSE_MAP
            or policy.depth != DEPTH or set(policy.trees) != {UNREAD_PREFIX, COMPRESSED_EVIDENCE}):
        raise ValueError(f"{POLICY}: check the first {DEPTH} lines against {LICENSE_MAP} "
                         "outside the model and retained evidence")


def _verify_inputs(ctx: Context) -> None:
    from markguard import pin

    pin.verify_index(ctx.root / "tools", ctx.corpus.indexed)
    if missing := {POLICY, LICENSE_MAP} - ctx.corpus.indexed:
        raise ValueError(f"missing indexed licensing input: {', '.join(sorted(missing))}")
    if drift := ctx.corpus.indexed.symmetric_difference(ctx.corpus.tracked):
        raise ValueError(f"missing or unmerged licensing inputs: {sorted(drift)}")


def run(ctx: Context) -> None:
    reporter, root = ctx.reporter, ctx.root
    reporter.line(HEADING)
    try:
        import markguard

        _verify_inputs(ctx)
        policy = markguard.load(root)
        validate(policy)
        result = markguard.scan_marks(root, policy, ctx.corpus.tracked,
                                      cache={LICENSE_MAP: ctx.text(LICENSE_MAP)})
    except (ImportError, OSError, SyntaxError, ValueError) as exc:
        ctx.shared["markable"] = []
        for rule in ("K-52", "K-53"):
            reporter.report(rule, "unusable licensing input:", [f"MarkGuard: {exc}"])
    else:
        ctx.shared["markable"] = result.markable
        reporter.report("K-52", "missing or invalid license mark(s):", result.faults,
                        f"all {len(result.markable)} markable files carry `{policy.default}` "
                        "in their own comment syntax")
        reporter.report("K-53", "unclassified file(s) or unused ruling(s):", result.rulings,
                        f"{len(policy.syntax)} comment syntaxes, {len(policy.exempt)} exemptions "
                        f"and {len(policy.trees)} excluded trees cover the tracked files")
    reporter.line()
