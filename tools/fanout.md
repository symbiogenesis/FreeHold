# Fan-out completion contract

`python tools/run.py fanout` integrates worktrees on local `main`, records
recommended validation and retires eligible lanes. The
[GitFanout package](README.md#updating-gitfanout) owns the Git operations,
journal and retirement. FreeHold owns the validation policy and guest output selection.

## Publication and completion invariant

The integrator resolves conflicts, co-reads and acceptance checks outside CI.
The user owns publication and hosted validation. The command completes locally
without credentials, network access or hosted CI. Legacy CI evidence applies
only to its tested revision. Pending, skipped, canceled and absent checks supply
no passing verdict. [Ownership](../AGENTS.md#worktree-isolation-and-ownership) · [Validation handoff](../AGENTS.md#tool-execution-and-validation)

## Usage

After workers commit their handoffs and stop using their lanes, start with a clean
`main` checkout and run these commands there. Use `python3` on Linux.

```console
python tools/run.py fanout complete batch-name --worktree <absolute-worker-path>
python tools/run.py fanout status batch-name --json
python tools/run.py worktree list --json
```

Use `complete` for the standard one-shot pass (initialize, integrate, repair,
run scoped preparation, freeze CI scope and retire). If conflicts, co-reads or
findings stop `complete`, resolve them on `main` and resume with `finish`.
Stepped subcommands remain available when integrating incrementally:

```console
python tools/run.py fanout init batch-name --worktree <absolute-worker-path>
python tools/run.py fanout integrate batch-name
python tools/run.py fanout finish batch-name
python tools/run.py fanout status batch-name --json
```

Repeat `--worktree` for each batch-owned lane, including temporary integration
lanes. Use `--host-worktree` to merge a lane whose checkout and branch the host
retains. A locked checkout can participate through `--host-worktree` only.
Omit both for an integrator-only batch. Confirm the completed journal and
check the worktree list for any batch-owned lanes that remain.

- `--remote` selects a remote's local tracking ref for `main`. It defaults to `origin`.
- `--full-ci` recommends full Host CI and all guest lanes when acceptance requires them.
- `--cold` recommends all guest lanes with cold installation and fresh proofs.
- `--reading-base COMMIT` recommends all guest lanes and supplies Guest CI's
  `reading_base`. Give a full lowercase SHA of the current `main` commit or an
  ancestor at initialization. At completion it must be a proper ancestor of the
  settled revision.
  [Guest CI inputs](ci/README.md#inputs-and-execution)
- Repeat `--defer` to record acceptance checks outside the workflow.

`integrate` uses ordinary merges. Each merge subject names the lane and, when
available, its latest unmerged non-merge commit's subject. Resolve conflicts on
`main` and complete the merge before resuming.

`finish` integrates remaining handoffs, runs `check --fix` (skipping redundant
repair when resuming an unchanged `"retiring"` batch without `--path`) and
requires a clean tree. It freezes [CI selection](ci/README.md#change-selection) against the locally
stored `refs/remotes/<remote>/main`, including changes committed before `init`.
The ref can be stale. Missing comparison history or a legacy journal without a
full-validation policy selects full validation. Cold runs and proof readings
keep the path-based Host CI selection. An unchanged resume uses the frozen
decision.

If the selection calls for full Host CI, `finish` runs the applicable local
preparation checks concurrently. Each has a five-minute limit except
`selftest --rule K-24`, which has fifteen minutes for the mutations and
the five sequential checker calls in its repair test. The command marks
omitted checks as not required. It selects `typecheck` when `tools/`
changed, `test --only test_lanes` when code, hardware, proof or contract
surfaces changed, and `test --only test_retained_evidence` when `tools/`,
retained evidence, Markdown or JSON files changed (`--full-ci` or unavailable
history runs all three). A finding, crash, timeout or change to the checkout or
revision stops retirement.

To commit integrator edits through `finish` (or an integrator-only `complete`),
start with an empty staging area and pass a checkout-relative `--path <file>`
for each file and `--message <message>`. `complete` refuses `--path` together
with worker lanes so clean merges precede explicit integrator commits. The command shows status and diffs, new UTF-8 contents
and new binary sizes and SHA-256 digests. It stages the named files for the
checker, then commits their contents after repair. Resolve findings and
co-reads, commit any other generated changes and record separate acceptance
verdicts before completing.

`status` reads `out/fanout/<batch>/state.json`, which records the local
`main` checkout, base, selected paths and heads, lane ownership, CI policy,
comparison base, changed paths, recommended checks, settled revision and deferred
acceptance checks. New journals identify the FreeHold policy. Existing FreeHold
journals remain readable. A completed batch at the same revision returns without
rerunning preparation or retirement. Initialize a new batch for another revision.

## Required behavior

- Require local `main` for initialization and completion, including legacy
  journals. Refuse changed handoffs and dirty workers. Stop on conflicts and
  leave Git's merge state for the integrator.
- Retire only explicitly batch-owned, clean and integrated worktrees under the
  primary checkout's `.worktrees/`. Verify resolved containment, branch identity
  and ancestry before non-forced removal of each checkout and branch. Preserve
  host-managed checkouts and work with unexpected branch changes. Keep workers
  stopped through retirement.
- Move useful ignored checkout outputs into the batch's `retained/` directory
  with same-filesystem renames. Keep guest outputs on the native build
  filesystem under `fanout-retained/`. Retain known log layouts with their
  companion receipts and record each destination. Leave ambiguous or unknown
  logs in place and record deferred retention.
- Refuse unsafe paths, active output locks and failed retention. Record
  progress atomically, revalidate inputs on resume and use a durable receipt
  to resume retirement after worktree removal.

## Acceptance

Use real temporary Git repositories to test offline initialization, one-shot
`complete`, integration
and retirement with unchanged remote refs, no network, credential or CI calls,
and refusal of the old wait option. Cover repeat completion, pending and completed
legacy journals, changed inputs, partial retirement, local tracking comparisons,
missing history, scoped parallel preparation and full, cold and reading overrides. Check that preparation
findings, timeouts and concurrent input changes block retirement. Retain controls
for dirty paths, containment, branch identity, ancestry, outputs and host ownership.

For fan-out changes, run focused tests and typecheck locally and recommend full
hosted validation through the [handoff](../AGENTS.md#tool-execution-and-validation).
