# Working rules

Read [README.md](README.md) first for the project goals and current status.
[PLAN.md](PLAN.md) tracks all outstanding work. Keep shared agent rules here.
Read the relevant contract before editing and resolve disagreements at the source.

FreeHold's security work is defensive engineering. When describing a test,
name the local model, component or fixture, the protection it exercises and
the expected result. A deliberately changed test copy checks whether the
test detects a regression. For cryptography, identify the published standard
and distinguish implementation conformance from the assumptions behind it.
See the [functional reference](docs/assurance/pq-reference-contract.md) and
[storage authentication contract](docs/assurance/aes-gcm-premise-dossier.md).

Follow [GitFanout](#worktree-isolation-and-ownership) for every change.
[Finish locally](#tool-execution-and-validation) and leave publication and hosted CI to the user.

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

- **Generate derived facts.** Use the owning generator for counts, tables, lists and line numbers. New views need both generation and checking. The integrator runs `check --fix` through [fanout](tools/fanout.md#usage) and resolves any remaining drift.
- **Declare executable Markdown inputs.** When a gate starts reading Markdown as configuration or an input moves, update the [CI classifier](tools/vos/ci_scope.py) and its focused controls together. Every consuming check must still run.
- **Follow the [register conventions](docs/requirements-register.md#how-to-read-this).** Preserve permanent IDs, prose order, decision criteria, declaration lines and derived bookmarks. A reviewer must be able to decide each obligation from the entry alone.
- **Read both sides of each K-61 finding.** Run `python tools/run.py coread --show <id>`. Use `python tools/run.py coread --bless <id>` only after confirming the entry and its prose agree.
- **Change the register before [coverage](docs/assurance/coverage-matrix.md#4-how-to-read-a-cell-and-how-to-change-one).** Fill every cell added by a new property or boundary.
- **Follow the [checklist conventions](PLAN.md#checklist-conventions)** for pricing, summaries, exact labels, archive entries and evidence. Keep open notes in the plan and landing evidence in the [completion log](docs/implementation/completion-log.md).
- **Describe the current state.** Replace superseded accounts. Keep only the latest review date when freshness matters. Preserve required landing dates, revisions and verdicts. Use `n/a` for inapplicable cells.
- **Link to the owner and read the target.** The validator checks existence. Confirm the section supports the claim. Preserve structural labels, external citations and historical evidence formats. In README.md, use descriptive links and short highlights. Keep mechanisms in the inventory tables or specification.
- **Compare sourced claims.** Remove invented opponents and unsupported slogans. Delete a framing sentence that resists two clear rewrites.
- **Incorporate outside critiques.** Check each disposition against the register. Record the judgment and responding plan item in [the critique](docs/background/critique.md). Add new work to the plan's Q-series, then remove the root working note.

## Before incorporating an upstream

Read the selected revision's own license files at the milestone that would incorporate it. Record the intended use and distribution in [THIRD-PARTY.md](THIRD-PARTY.md), following [the project's licensing rules](COPYRIGHT.md#terms-this-tree-does-not-carry). Do not infer terms from a project's lineage or treat a pin as permission to copy its source.

Check pins with `git ls-files -s upstream`. Mode `160000` identifies a gitlink even when a linked worktree has no initialized submodule. Inspect vendored and fetched dependencies separately.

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

<a id="worktree-isolation-and-ownership"></a>

## GitFanout

Reserve local `main` for integration, even when working alone. Use the
[pinned GitFanout dependency](tools/README.md#updating-gitfanout) in consumers.
Never vendor it. Develop GitFanout in its own checkout.

1. **Isolate.** Follow the [worktree procedure](tools/README.md#worktree-isolation-during-fan-out).
   Use `worktree create` with an explicit base and `--json` for each writer or
   builder. Verify existing assignments with `worktree verify`. Give each worker
   the absolute path, base commit, owned files and focused checks. Read-only
   reviewers may share a clean, idle checkout.
2. **Hand off.** Run the focused checks. Review `git status --short` and
   `git diff -- <path>`. Stage by path and commit each logical change separately.
   Report the clean tip, results and risks, then stop using the worktree.
3. **Integrate.** One integrator runs [fanout complete](tools/fanout.md#usage)
   on clean `main` with a unique batch name and the [validation options](#tool-execution-and-validation).
   Pass absolute paths with `--worktree` for batch-owned lanes and
   `--host-worktree` to preserve host-managed checkouts and branches.
   The integrator owns shared instructions, co-reads and generated files unless explicitly assigned.
4. **Finish.** After an interruption, inspect `fanout status`, resolve findings
   and co-reads, commit repairs by path on `main` and resume the same batch with
   `fanout finish`. Confirm with `fanout status` and `worktree list` that all
   session work is on local `main` and all eligible batch-owned worktrees and
   temporary branches have retired.

## Running and changing tools

Land the item's [contract and acceptance predicate](PLAN.md#checklist-conventions)
before implementation. Unrelated work may proceed. Use `run.py model wait` or
`run.py rtl wait` for required local builds and record the completion verdict.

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

Use the exact Python patch release in [project.requires-python](tools/pyproject.toml)
for bootstrap, Windows, WSL, CI, standalone scripts and developer commands.
Derive checker targets from its major and minor versions. Update every consumer
together. Keep no separate version floor or compatibility path.

Read the [tool guide](tools/README.md) before changing Python tools or their
configuration. Run `python tools/run.py <command>` on Windows (it dispatches
toolchain work to WSL) and `python3 tools/run.py <command>` on Linux and in WSL.
Use `help` to list commands and `<command> --help` for options. When a Windows
sandbox hides Git, Python or uv, follow [host tool discovery](tools/README.md#host-tool-discovery)
and escalate blocked access before switching shells or installing replacements.

**Local checks.** Follow the [check schedule](tools/README.md#check-scheduling-during-fan-out).
Scouts run no gates. Workers run neither `--fix` nor bare `run.py`. Record the
reason, scope and verdict for focused checks and local builds. The integrator
handles acceptance checks outside the CI workflows.

**Hosted checks.** Run full host and guest suites, proof gates and all benchmarks
only on GitHub Actions, even during outages. For the full native Sail census,
generation, Python validation and corruption replay require GitHub-hosted runners. Never
run or restart them locally, including `qualify_controls`, independent replay of
native-sized evidence, scratch diagnostics or profiling. Small fixtures and focused
helper tests are allowed. See the [census rule](docs/implementation/contracts/sail-support-census.md#hosted-only-execution)
and [performance follow-up](PLAN.md#native-sail-census-validation).

**Validation handoff.** [Integrate locally](#worktree-isolation-and-ownership).
Never push, including through scripts. The user owns [Host CI](.github/workflows/host-gates.yml)
and [Guest CI](.github/workflows/guest-gates.yml). Do not dispatch or monitor
them without explicit user direction. Finish without waiting for hosted verdicts.

- Let `fanout` freeze the [recommended checks](tools/ci/README.md#change-selection)
  against the local tracking ref for `main`. The ref may be stale. Missing
  history selects full validation. Use `--full-ci` at initialization when the
  acceptance predicate requires full coverage. Use `--cold` for fresh proofs
  or cold installation evidence. See [batch options](tools/fanout.md#usage)
  for proof readings and deferred checks.
- Record the integrated revision, comparison base, selected and omitted checks,
  local verdicts and deferred acceptance. Mark intentional omissions as
  `not required`. Pending, skipped and canceled checks supply no passing evidence.
  Report hosted results only from user-supplied evidence or requested inspection.
  Refresh evidence when inputs change. Reuse the frozen selection on an unchanged resume.

### Checker and test development

- **Follow the [checker rule procedure](tools/README.md#adding-a-rule-to-the-checker).** Include metadata, a mutant and the floor or fail-closed justification for each enumeration reader. Regenerate the registry views through the checker.
- **Generate validation wherever an oracle exists.** Follow the [generator guide](tools/README.md#the-three-generators-and-what-each-answers). Count compilation failures as stillborn mutants. Count detected mutants as kills and investigate survivors.
- **Reserve the checkout for `seed properties`.** It mutates `model/` in place. Exclude every other reader, writer, gate and staging operation throughout the run, including other windows. Check for overlapping mutations after unexpected capability-format or selftest-baseline failures.
- **Account for corpus membership.** The checker reads indexed files from the working tree. Selftest also copies non-ignored untracked files. Put disposable agent files in a unique session directory under the system temporary directory outside all repositories and worktrees. Follow the [placement rules](tools/README.md#where-a-file-lives-and-which-lane-touches-it) for tool outputs. Track intended deliverables before final validation.
