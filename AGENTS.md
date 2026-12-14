# Working rules

Read [README.md](README.md) first for the project's purpose, design goals, and current status.

[PLAN.md](PLAN.md) is the source of truth for all outstanding work.

AGENTS.md owns shared agent instructions. Edit shared rules here. The linked artifacts own the detailed contracts summarized below; check them before changing the relevant area and resolve disagreements at their source.

Follow the [validation handoff](#tool-execution-and-validation): finish locally,
record the selected checks, and leave all pushes and hosted CI to the user.

## Repository map

| Artifact | Purpose |
| --- | --- |
| [docs/README.md](docs/README.md) | Document index by subject |
| [docs/spec.md](docs/spec.md) | Design and rationale |
| [docs/requirements-register.md](docs/requirements-register.md) | Normative obligations audited by the review gate |
| [docs/assurance/coverage-matrix.md](docs/assurance/coverage-matrix.md) | Property-boundary coverage traced to the register |
| [PLAN.md](PLAN.md) | Unified backlog, build order, acceptance predicates, estimates, and execution state |
| [docs/implementation/completion-log.md](docs/implementation/completion-log.md) | Recorded landing evidence |
| [docs/hardware/absence-contract.md](docs/hardware/absence-contract.md) | Hardware structures the audit must not find |
| [model/](model/) | Curated Sail model |
| [rtl/](rtl/) | Authored RTL and synthesis provenance |
| [proofs/](proofs/) | Gallina sources and proof metadata |
| [kernel/](kernel/README.md) | The kernel instance's C and its host harness |
| [firmware/](firmware/README.md) | Boot-chain firmware and its boot-handoff harness |
| [components/](components/README.md) | System services, libraries and their local harnesses |
| [interfaces/](interfaces/) | Shared interface declarations and schemas |
| [corpus/](corpus/) | Differential execution programs and manifest |
| [tools/README.md](tools/README.md) | Commands, toolchain, validation, and tool-development rules |
| [THIRD-PARTY.md](THIRD-PARTY.md) | Upstream licenses and incorporation status |

## Before editing a document

- **Generate derived facts from their owner.** Do not hand-maintain counts, tables, lists, or line numbers determined by another artifact. Use the owning generator; `tools/check.py --fix` repairs the derived artifacts it supports and reports other disagreements. New derived views need generation and checking. See the [register preamble](docs/requirements-register.md#how-to-read-this) and [checklist conventions](PLAN.md#checklist-conventions).
- **Declare executable document inputs.** When a gate starts reading Markdown as configuration, or such an input moves, update the [CI classifier](tools/vos/ci_scope.py) and its focused controls in the same change. The prose-only exemption must preserve every consuming check.
- **Keep requirement IDs permanent and entries in prose order.** Strike retired requirements without renumbering or reusing IDs. Use a letter suffix for an insertion between existing requirements. Follow the [register's entry format](docs/requirements-register.md#how-to-read-this): acceptance criteria first, then applicable `· Fail-closed:`, `· RoT-fresh:`, and `· Trace:` lines. Fail-closed and freshness declarations determine membership in their collected sets. Prose bookmarks derive from the requirement ID; spell out only non-default prose citations.
- **Keep each obligation decidable from its entry.** Every criterion must contribute to the decision. Delete or make testable a clause that does not; do not move required decision detail into prose to shorten the register.
- **Re-read changed entry/prose pairs.** K-61 reports pairs whose contents changed. Use `python tools/run.py coread --show <id>`, read both sides, and then `python tools/run.py coread --bless <id>` to record agreement. Blessing requires judgment and is never an arithmetic repair.
- **Change the register before changing coverage.** A new property or boundary requires every new property-boundary cell to be filled. See [coverage maintenance](docs/assurance/coverage-matrix.md#4-how-to-read-a-cell-and-how-to-change-one).
- **Keep estimates and landing evidence in their assigned places.** Each estimated item has one estimate cell; a parent whose children carry the estimates has none. Let the checker repair aggregate totals and shares. Landed or struck items have one [completion-log](docs/implementation/completion-log.md) entry with the exact checklist label. Archive accepted priced leaves there with their estimate when removing them from PLAN.md. A landed item still listed in PLAN.md keeps its header, cell, one summary line, and log link. Open-item notes stay in PLAN.md. Follow the [checklist conventions](PLAN.md#checklist-conventions).
- **Use current-state prose.** State the current decision, finding and evidence; replace superseded accounts instead of appending review, re-reading or search history. Keep a single latest review date only when freshness matters. Git owns editorial history; completion records retain required landing dates, revisions and validation evidence without a step-by-step work log. Write `n/a` for a not-applicable cell, never a blank or bare dash.
- **Link section references to their owners and read their targets.** The maintained link validator checks that the destination exists; judging whether the sentence means that section still requires reading it. Keep structural labels, external citations and retained historical evidence in their prescribed formats. In README.md, use descriptive links, keep highlights concise, and put mechanism in the inventory tables or specification.
- **Make comparisons against sourced claims.** Remove invented opponents and unsupported slogans. Delete a framing sentence that resists two clear rewrites.
- **Fold outside critiques into their owners.** Check each disposition against the register, put the judgment in [the critique](docs/background/critique.md) with the plan item that answers it, and put resulting work in the plan's Q-series. Once incorporated, remove the root working note.

## Before incorporating an upstream

Read the selected revision's own license files at the milestone that would incorporate it. Record the intended use and distribution in [THIRD-PARTY.md](THIRD-PARTY.md), following [the project's licensing rules](COPYRIGHT.md#terms-this-tree-does-not-carry). Do not infer terms from a project's lineage or treat a pin as permission to copy its source.

Use `git ls-files -s upstream` to inspect tracked pins: mode `160000` identifies a gitlink, not vendored files. Inspect vendored and fetched dependencies separately. A linked worktree's uninitialized submodule status does not establish that the repository lacks the pin.

## Before writing source comments

Use [checked Markdown references](tools/README.md#checked-references-in-source-comments)
when a comment or docstring sends readers to a local file, document section or
supported declaration. Include the declaration fragment when the claim depends
on that declaration; keep examples fenced and regenerate generated sources
through their owner. K-12 reports stale references during the host corpus check.

## Before editing C

Follow the [authored C language profile](docs/implementation/c-language-profile.md)
for host and target dialects, declarations, initialization and source bindings.
The selected compiler and semantic contracts determine admissibility; preserve
the firmware campaign's frozen bytes and regenerate derived C through its owner.

## Before editing the model or RTL

- **Preserve model bytes outside the intended edit.** [model/](model/) is a modified upstream derivative; [.gitattributes](.gitattributes) sets `model/** -text -eol`, so Git stores its line endings verbatim. Write UTF-8 with LF; avoid PowerShell array writes that introduce CRLF. Use absolute paths with `[System.IO.File]` APIs, whose relative paths follow the process directory rather than `Set-Location`. When vendoring, use `git -c core.autocrlf=false archive`. After scripted edits, inspect `git diff --stat` and `git ls-files --eol -- model` for unintended rewrites.
- **Keep imported RTL in its upstream repository.** [rtl/](rtl/) holds authored files and uses the repository's LF text rules; imported cores are reached through gitlinks under `upstream/`.
- **Update synthesis bindings together.** A setting named by [synthesis provenance](rtl/synthesis-provenance.md) must match the configuration package's literal and the [absence contract](docs/hardware/absence-contract.md). K-76 checks that relation; preserve it when changing a setting or claimed absence.

## Worktree isolation and ownership

**Never push anything. Finish every session with all of its work merged into
local `main` and its owned worktrees and temporary branches retired.** The user
owns every push, including `main`, branches and tags. Worktrees and work
branches provide temporary local isolation; a branch handoff does not complete
a session. Never author edits, run builds, or invoke mutating tools directly in
the primary `main` checkout—keep `main` clean and reserved for integration,
post-merge conflict/repair/`coread` resolution, and retirement. Integrate and
resolve conflicts on local `main`, complete the local validation handoff, then
retire every eligible batch-owned worktree and its local branch. Preserve
another active session's uncommitted work; coordinate integration rather than
ending with this session's work stranded.

**Put logical changes into individual commits, and inspect hunks before staging by path; never use `git add -A`.** Run `git status --short` and `git diff -- <path>` before staging. Investigate unexpected paths and leave another session's hunks to their owner, even inside a file you edited. In a multi-lane fan-out, the integrator owns shared instructions, arithmetic repair, and the final gate for the settled batch; a session whose own task edits shared instructions still works in a dedicated worktree and integrates through `fanout`.

**Use the Python fan-out workflow for every editing, build, or mutating session—including single-agent sessions with no subagents.** Run
`python tools/run.py worktree` for setup and `python tools/run.py fanout` for
integration and cleanup. On Linux, use `python3`.

1. **Create and verify worktrees before editing or dispatch.** From the host,
   provision dedicated Git worktrees (each on its own fresh branch under
   `.worktrees/`) at the intended committed revision for **all work**—both a
   single-agent session's own edits, builds, or mutating runs and every
   **writing** subagent or subagent running builds or mutating tools—using
   `python tools/run.py worktree create <lane1> [<lane2> ...] --base HEAD --json`
   (or `worktree verify` for host-provisioned worktrees). **Read-only sessions,
   scouts, and reviewers** do not need a dedicated worktree when reading a
   clean, quiescent checkout (such as clean `main` before integration edits
   begin, or a committed, stopped worker checkout) and running no gates or
   builds; isolate a reader only if its target checkout is concurrently mutated
   (e.g., active edits or `seed properties`). Give each isolated worker its
   absolute path, base revision, owned files, focused checks and integrator.
   Every authoring call targets its assigned worktree and follows the output
   placement rules; only integration touches `main`. [Isolation procedure](tools/README.md#worktree-isolation-during-fan-out) · [Filesystem placement](tools/README.md#where-a-file-lives-and-which-lane-touches-it)
2. **Author in the worktree, commit each logical change separately, and verify once.**
   Inside each worktree lane (single-agent or subagent), put each logical change
   into its own individual commit—inspecting `git status --short` and
   `git diff -- <path>` and staging explicitly by path, never `git add -A`. Run
   only narrow feedback needed to guide the lane's own edit (such as
   `test --only <edited_module>`, `selftest --rule K-xxx`,
   `prepare python --path <file>`, `prepare model --path <file>`, or targeted
   single-module compilation). Lanes **do not** run whole-corpus `check`,
   `check --fix`, `typecheck`, `markdown`, bare `run.py`, full-corpus
   `run.py proofs`, or broad multi-module sweeps unless debugging a failure that
   requires them, and **do not** modify or commit shared derived files or
   receipts (`proofs/proof-evidence.json`, `tools/co-read.json`, `PLAN.md`
   aggregate totals) unless explicitly assigned. Skip separate pre-merge
   vetting or review loops on unmerged branches unless a merge-blocking design
   question requires it. Leave each worktree clean with all logical commits
   recorded, report the handoff revision, narrow check results and open risks,
   and stop using the worktree before integration.
3. **Integrate everything back to `main`, validate, and clean up worktrees and branches.**
   From clean `main`, run `python tools/run.py fanout complete <batch> --worktree <path> ...`
   (using `--host-worktree` for host-managed lanes) to initialize, merge every
   lane into local `main`, repair derived facts, run applicable precompletion
   checks in parallel, freeze recommended CI scope, and retire every eligible
   batch-owned worktree and its local branch in one pass. If conflicts, shared
   edits, co-reads, or findings stop completion, perform the **single post-merge
   vetting and `coread` pass** on settled `main`, commit explicit repairs by
   path, and resume with `python tools/run.py fanout finish <batch>` (`fanout
   init` and `fanout integrate` remain available when stepping manually). Confirm
   afterward that no batch-owned worktrees or temporary local branches remain
   behind; keep host-managed worktrees at their assigned locations and leave
   their cleanup to the host. Use `fanout status <batch>` to read the journal. [Fan-out usage](tools/fanout.md#usage) · [Validation handoff](#tool-execution-and-validation) · [Retirement rules](tools/fanout.md#required-behavior)
4. **Verify once after merge.** Do not re-run a worker's focused unit test or
   targeted check on `main` when the merge was clean and no other lane or
   integrator edit touched its inputs (Host CI validates the complete merged
   suite). Re-run a focused check on `main` only when lanes overlapped, a
   conflict was resolved, or acceptance requires a local joined check outside
   CI. For proof, model, or RTL changes, do not run full `proofs` / `model` /
   `rtl` sweeps in worker lanes and again on `main`; defer full proof/model/RTL
   gates to Guest CI via the `fanout` handoff, running at most one local
   incremental check on `main` only when acceptance requires local evidence
   outside Guest CI or to debug a cross-lane join.

Implementation starts only after the item's [contract and acceptance predicate](PLAN.md#checklist-conventions) are landed; unrelated work may proceed. Wait for necessary local builds through `run.py model wait` or `run.py rtl wait` and use the command's completion verdict.

## Running and changing tools

### Agent-independent proof assistance

Before proof search or repair, read and follow the
[portable proof workflow](docs/assurance/proof-assistance.md). It owns the repair
constraints, frozen readings, budgets and acceptance requirements. Its
[acceptance step](docs/assurance/proof-assistance.md#bounded-repair-workflow) selects
`cold: true` in the validation handoff below for a candidate repair or refutation.

### Agent-independent Sail assistance

Before editing Sail, read and follow the
[portable Sail workflow](docs/assurance/sail-assistance.md). It owns the candidate
constraints, bounded journal, recovery and behavioral checks. Complete its
[acceptance step](docs/assurance/sail-assistance.md#agent-workflow) through the
validation handoff below.

### Tool execution and validation

Use one exact Python release everywhere. `project.requires-python` in
[tools/pyproject.toml](tools/pyproject.toml) is its sole owner. The bootstrap,
Windows host, WSL guest, CI, standalone scripts and developer commands all require
that same patch release. Derive checker language targets from its major and minor.
Do not maintain older-version compatibility paths or separate interpreter floors.
Upgrade every consumer together when changing the owner.

Use `python tools/run.py <command>` on Windows; it dispatches toolchain commands into WSL. On Linux, including the WSL guest, use `python3 tools/run.py <command>` directly. `python tools/run.py help` lists commands and `python tools/run.py <command> --help` gives their options. Read [the tool guide](tools/README.md) before changing Python tools or their configuration.

If a sandboxed Windows shell reports installed tools as missing, follow
[host tool discovery](tools/README.md#host-tool-discovery) before installing replacements
or switching shells. Use the execution tool's escalation mechanism when access
restrictions hide installed Git, Python or uv.

Follow the [check schedule](tools/README.md#check-scheduling-during-fan-out) for
focused feedback, derived-artifact repair and integration order. Read-only scouts
run no gates; workers do not run `--fix` or bare `run.py`. Run complete host and
guest suites, proof gates and all benchmarks only on GitHub Actions, including
during a hosted-service outage. Local builds and focused checks are allowed;
record their reason, scope and verdict. They do not replace hosted acceptance.

Run full native Sail census generation, Python validation and corruption-control
replay only on GitHub-hosted Actions runners. This includes `census.py`'s
`qualify_controls` loop and independent replay of native-sized retained emissions.
Do not launch or restart these workloads locally, in WSL or on the host, including
profiling or diagnostic attempts through a scratch harness. Small fixture and
focused helper tests remain allowed locally. The [census execution rule](docs/implementation/contracts/sail-support-census.md#hosted-only-execution)
and [performance follow-up](PLAN.md#native-sail-census-validation)
own the detailed scope and follow-up.

For the settled batch:

Use `fanout complete` (or `fanout finish` when resuming) for the local
validation handoff in the
[worktree workflow](#worktree-isolation-and-ownership). The integrator owns
acceptance checks outside the CI workflows. `fanout complete` and
`fanout finish` complete without
publishing, dispatching, querying, polling or waiting for either Host CI or Guest CI.

1. Finish authored and generated changes in their worktree lanes, track
   deliverables by path, merge all session work into local `main` through
   `fanout`, resolve co-reads and known findings, commit any post-merge repairs
   by path, and retire every eligible batch-owned worktree and local branch. A
   session is not complete while its work remains off local `main` or while its
   batch-owned worktrees or temporary local branches remain unretired. Never
   push, including through scripts or other indirect commands.
2. The user owns [Host CI](.github/workflows/host-gates.yml) and
   [Guest CI](.github/workflows/guest-gates.yml), including publication, dispatch,
   monitoring and verdicts. Do not dispatch or monitor CI unless the user explicitly
   directs that action. Never wait for CI as part of session completion.
   The [shared CI selection](tools/ci/README.md#change-selection) retains
   the corpus checker and Markdown validation for prose-only changes; executable
   changes also run the host suites, and affected model inputs run their hooks.
3. Let `fanout` compare the settled revision with the locally available remote
   tracking ref for `main` and freeze the recommended selection in its journal.
   It neither contacts the remote nor updates tracking refs; the recorded base may
   be stale. Unavailable history selects full validation. Prose-only changes need
   no guest lanes. Model changes select model and RTL,
   RTL changes select RTL, and proof changes select proofs; mixed changes take
   the union. Machine-readable Markdown, shared tooling, CI configuration,
   unknown paths or unavailable history retain full validation. Use
   `fanout complete --full-ci` (or `fanout init --full-ci`) when the item's
   acceptance predicate requires broader checks. `--cold` or a proof-reading base also selects every guest lane;
   use `--cold` when acceptance requires `proofs --fresh` or cold installation
   evidence. The [Guest CI contract](tools/ci/README.md) owns execution and
   proof reuse; checks outside it retain their acceptance requirements.
4. Record the local revision, comparison base, recommended and omitted checks,
   local verdicts and deferred acceptance checks. Hosted validation is user-managed
   and supplies no verdict until the user provides evidence or requests inspection.
   **Finish without pushing or waiting for Host CI or Guest CI.**
   Pending hosted verdicts do not block local completion and must never be reported
   as passed. Skipped or canceled
   gates likewise supply no passing evidence. An intentional scope omission is
   recorded as not required, never as a passing check. Changed inputs require
   refreshed evidence; reuse the frozen selection on an unchanged resume.

- **Add a checker rule with required metadata and a mutant.** Update the appropriate [check module](tools/vos/checks/), [authored registry](tools/check-registry.json), and [selftest](tools/vos/cli/selftest.py). Regenerate the [registry views](tools/check-rules.md) through the checker; do not edit their generated regions. Enumeration readers also need the applicable floor or documented fail-closed treatment. See [adding a rule](tools/README.md#adding-a-rule-to-the-checker).
- **Generate validation where an oracle exists.** Use `oracle`, `seed`, and `quickchick` as described in [the generator guide](tools/README.md#the-three-generators-and-what-each-answers). Distinguish stillborn mutants (did not compile), killed mutants (detected), and survivors (not detected); compilation failures are not kills, and survival needs investigation.
- **Reserve the checkout exclusively for `seed properties`.** It temporarily mutates `model/` in place. No other reader, writer, gate, or staging operation may use that checkout for the entire run, including another window. Investigate unexpected capability-format or selftest-baseline failures for an overlapping mutation run.
- **Account for corpus membership.** The checker reads working-tree contents of indexed files; new documents are invisible until tracked. The selftest also copies non-ignored untracked files, so its baseline can differ. Keep disposable agent files in a unique session directory under the system temporary directory, outside repositories and worktrees; follow the [filesystem placement rules](tools/README.md#where-a-file-lives-and-which-lane-touches-it) for tool outputs. Track intended deliverables before final validation.
