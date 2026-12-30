#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check every derived fact in this repository against the artifact that owns it.

Check groups are registered in [vos/checks/__init__.py](vos/checks/__init__.py#GROUPS) and
bound to `K-nn` rules in [check-registry.json](check-registry.json), which generates
[check-rules.md](check-rules.md). Each clean group's actual verdicts are verified against
its registry declarations, and [`meta`](vos/checks/meta.py#run) checks the registry and
its generated views.

Run with `--fix` to repair derived artifacts and arithmetic figures (generated views,
asserted counts, compounded products, coverage-matrix standing cells, and checklist
totals and shares) from their owners. All other findings require manual edits.

`--through K-nn` stops after the group that decides that rule.
[`selftest`](vos/cli/selftest.py#main) uses `--only-rule K-nn` to run the deciding
group and its prerequisites, then runs the full checker if the mutant survives.

When [`timings.claim`](vos/timings.py#claim) is active (under `run.py --summary`), wall
and CPU durations for each fixed phase, check group, and generated-artifact row are
written to the timing record file.

Exit 0 clean, 1 on any finding. The repository root is resolved from this file's path
rather than the working directory.
"""

import argparse
import io
import re
import sys
from pathlib import Path

# Put `tools/` on `sys.path` so `vos` can be imported without package installation.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vos import pyversion

if __name__ == "__main__":
    try:
        pyversion.require_supported(Path(__file__).resolve().parents[1])
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error

from vos import checkregistry, timings, toolenv
from vos import corpus as corpus_mod

if __name__ == "__main__":
    code = toolenv.bootstrap(corpus_mod.find_root(), ["check", *sys.argv[1:]])
    if code is not None:
        sys.exit(code)

_IMPORTING = timings.reading()

from vos.checks import GROUPS, Context, generated, group_closure  # noqa: E402  (timed by the readings either side)
from vos.register import read_artifacts, read_register  # noqa: E402
from vos.report import Reporter  # noqa: E402

_IMPORTED = timings.reading()


def _utf8_output() -> None:
    """Reconfigure stdout and stderr to UTF-8 when backed by `io.TextIOWrapper`."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")


def run(root: Path, fix: bool = False, through: str | None = None,
        only_rule: str | None = None,
        clock: timings.Clock | None = None, *,
        mutated_markdown: frozenset[str] = frozenset()) -> Reporter:
    """Run the corpus checker and return its [`Reporter`](vos/report.py#Reporter).

    `through` stops the run after the group that decides that rule. `only_rule` runs
    only that rule's owning group and its transitive prerequisite groups. `clock`
    records durations for the pre-group phases, each executed group, and sub-steps
    measured within a group.
    """
    if fix and (through is not None or only_rule is not None):
        raise ValueError("--fix repairs the whole run; it cannot stop at or narrow to one rule")
    if through is not None and only_rule is not None:
        raise ValueError("--through and --only-rule are mutually exclusive")
    run_clock = clock or timings.Clock()
    with run_clock.timing("phase", "corpus load"):
        corpus = corpus_mod.load(root, mutated_markdown=mutated_markdown if bool(only_rule) else frozenset())
    with run_clock.timing("phase", "register read"):
        requirements = read_register(corpus)
    with run_clock.timing("phase", "artifacts read"):
        artifacts = read_artifacts(corpus)
    ctx = Context(root=root, corpus=corpus, requirements=requirements,
                  artifacts=artifacts, reporter=Reporter(), fix=fix, clock=run_clock)
    try:
        ctx.registry = checkregistry.read(root)
        groups = ctx.registry.bind((group.__name__.rpartition(".")[2], group.run)
                                   for group in GROUPS)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        ctx.reporter.report("K-00", "invalid executable rule registry:", [str(exc)])
        return ctx.reporter
    through_verdict = (re.compile(rf"\s*(?:ok|FAIL) {re.escape(through)}:")
                       if through is not None and through else None)
    target_group: str | None = None
    needed_groups: set[str] | None = None
    if only_rule is not None and only_rule:
        target_group = next(
            (group.name for group in groups if any(rule.ident == only_rule for rule in group.rules)),
            None,
        )
        if target_group is not None:
            needed_groups = group_closure(target_group, only_rule)
            ctx.target_rule = only_rule
    selected = [group for group in groups if needed_groups is None or group.name in needed_groups]
    skipped = len(groups) - len(selected)
    for index, group in enumerate(selected):
        output_start = len(ctx.reporter.out)
        ctx.decisions_before_group = len(ctx.reporter.decisions)
        ctx.findings_before_group = ctx.reporter.findings
        with run_clock.timing("group", group.name):
            group.run(ctx)
        if group.name != "meta":
            expected_rules = (
                tuple(rule for rule in group.rules if rule.ident == only_rule)
                if only_rule is not None and group.name == target_group and group.name in {"pins", "floors"}
                else group.rules
            )
            ctx.registry_faults += checkregistry.verdict_faults(
                expected_rules, ctx.reporter.decisions[ctx.decisions_before_group:],
                clean=ctx.reporter.findings == ctx.findings_before_group)
        if through_verdict is not None and any(
                through_verdict.match(line) for line in ctx.reporter.out[output_start:]):
            skipped = len(groups) - index - 1
            break

    if fix:
        def write(name: str, text: str) -> None:
            # Preserve existing line endings (`newline=""`) when writing repaired text.
            (root / name).write_text(text, encoding="utf-8", newline="")

        has_repairs = bool(ctx.fixed)
        refresh = bool(ctx.fixed.keys() - generated.COMPOSITION_PROJECTIONS)
        if refresh:
            for name in generated.COMPOSITION_REPAIRS:
                ctx.fixed.pop(name, None)
        for name, text in ctx.fixed.items():
            if name not in generated.COMPOSITION_REPAIRS:
                write(name, text)
        if has_repairs:
            generated.publish_composition_repairs(ctx, write, refresh=refresh)
        ctx.reporter.line(f"rewrote {len(ctx.fixed)} file(s)." if ctx.fixed
                          else "nothing to rewrite.")

    if skipped:
        if only_rule is not None:
            ctx.reporter.line(f"ran {len(groups) - skipped} of {len(groups)} group(s) for "
                              f"{only_rule}; {skipped} unrelated group(s) decided nothing.")
        else:
            ctx.reporter.line(f"stopped after the group deciding {through}; "
                              f"the {skipped} later group(s) decided nothing.")
    if ctx.reporter.findings:
        ctx.reporter.line(f"{ctx.reporter.findings} finding(s).")
    elif not skipped:
        ctx.reporter.line("every derived fact agrees with its artifact.")
    return ctx.reporter


def main(argv: list[str] | None = None, *, mutated_markdown: list[str] | None = None) -> int:
    _utf8_output()
    parser = argparse.ArgumentParser(
        prog="run.py check" if __name__ != "__main__" else None,
        description="Check every derived fact against the artifact that owns it.")
    parser.add_argument("--fix", action="store_true",
                        help="repair derived counts, estimates and generated artifacts")
    parser.add_argument("--through", metavar="RULE",
                        help="stop after the group that checks RULE (e.g. K-61)")
    parser.add_argument("--only-rule", metavar="RULE",
                        help="run the group that checks RULE and its prerequisites")
    args = parser.parse_args(argv)
    if args.fix and (args.through or args.only_rule):
        parser.error("--fix repairs the whole run; it cannot stop at or narrow to one rule")
    if args.through and args.only_rule:
        parser.error("--through and --only-rule are mutually exclusive")

    # Claim the timing record path before running groups so child processes do not inherit it.
    record = timings.claim()
    clock = timings.Clock(cpu=True, origin=_IMPORTING.wall)
    clock.span("phase", "imports", _IMPORTING, _IMPORTED)
    report = run(corpus_mod.find_root(), fix=args.fix, through=args.through,
                 only_rule=args.only_rule, clock=clock, mutated_markdown=frozenset(mutated_markdown or ()))
    print("\n".join(report.out))
    timings.write(record, clock.units())
    return 1 if report.findings else 0


if __name__ == "__main__":
    sys.exit(main())
