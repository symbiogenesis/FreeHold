# Fan-out completion contract

Use `python tools/run.py fanout` to merge worktrees into local `main`, record
the recommended checks and retire eligible worktrees. The
[GitFanout package](README.md#updating-gitfanout) handles Git operations,
the journal and retirement. FreeHold selects checks and guest outputs.

## Publication and completion invariant

The integrator resolves conflicts, co-reads and required checks outside CI.
The user owns publication and hosted validation. Completion runs locally
without credentials or network access. Only completed checks on the tested
revision supply verdicts.
[Ownership and validation handoff](../AGENTS.md#tool-execution-and-validation)

## Usage

After workers commit their handoffs and stop using their lanes, start with a clean
`main` checkout and run these commands there. Use `python3` on Linux.

```console
python tools/run.py fanout complete batch-name --worktree <absolute-worker-path>
python tools/run.py fanout status batch-name --json
python tools/run.py worktree list --json
```

Use a unique batch name. Repeat `--worktree` with the absolute path of each
checkout and branch to retire. Use `--host-worktree` to keep both. Locked
checkouts require `--host-worktree`. Omit both for an integrator-only batch.

`complete` initializes the journal, merges the committed handoffs and runs
`finish`. If interrupted, inspect `status`, resolve conflicts and findings
on `main`, complete any pending merge, then resume the same batch with
`finish`. Confirm the final status and worktree list.

For incremental integration, split the same operation into steps.

```console
python tools/run.py fanout init batch-name --worktree <absolute-worker-path>
python tools/run.py fanout integrate batch-name
python tools/run.py fanout finish batch-name
python tools/run.py fanout status batch-name --json
```

### Options for `complete` and `init`

- `--remote` selects a remote's local tracking ref for `main`. It defaults to `origin`.
- `--full-ci` recommends full Host CI and all guest lanes when acceptance requires them.
- `--cold` recommends all guest lanes with cold installation and fresh proofs.
- `--reading-base COMMIT` recommends all guest lanes and supplies Guest CI's
  `reading_base`. Give a full lowercase SHA of the current `main` commit or an
  ancestor at initialization. At completion it must be a proper ancestor of the
  settled revision.
  [Guest CI inputs](ci/README.md#inputs-and-execution)
- Repeat `--defer` to record acceptance checks outside the workflow.

### Merge and validation

`integrate` uses ordinary merges. Each merge subject identifies the lane
and, when available, its latest unmerged non-merge commit's subject.

`finish` merges remaining handoffs, runs `check --fix` and requires a clean
tree. It records the [CI selection](ci/README.md#change-selection) against
the local `refs/remotes/<remote>/main`, including changes made before
`init`. The ref can be stale. Missing history and legacy journals without
a selection policy require full validation. Cold runs and proof readings
retain the path-based Host CI selection.

For full Host CI selections, the [local preparation rules](vos/cli/fanout.py#_PRECOMPLETION_RULES)
select checks by changed path. They run concurrently, with five minutes per
check and fifteen for `selftest --rule K-24`. Full overrides and unavailable
or empty comparisons select every preparation check. A finding, crash,
timeout or concurrent change to the checkout or revision stops retirement.

An unchanged resume reuses the recorded selection. At the `retiring` stage,
resuming without integrator edits also skips repair and preparation.

### Integrator edits and journal

To commit integrator edits through `finish` (or an integrator-only `complete`),
start with an empty staging area and pass a checkout-relative `--path <file>`
for each file and `--message <message>`. `complete` refuses `--path` together
with worker lanes so clean merges precede explicit integrator commits. The command shows status and diffs, new UTF-8 contents
and new binary sizes and SHA-256 digests. It stages the named files for the
checker, then commits their contents after repair. Resolve findings and
co-reads, commit any other generated changes and record separate acceptance
verdicts before completing.

`status` reads `out/fanout/<batch>/state.json`. The journal records the
checkout, handoffs, ownership, comparison base, changed paths, recommended
checks, settled revision and deferred acceptance checks. New journals name
the FreeHold policy. Older journals remain readable. A completed batch at the
same revision needs no further checks or retirement. Start a new batch for a
new revision.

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
`complete`, integration and retirement with unchanged remote refs, no network, credential or CI calls,
and refusal of the old wait option. Cover repeat completion, pending and completed
legacy journals, changed inputs, partial retirement, local tracking comparisons,
missing history, scoped parallel preparation and full, cold and reading overrides. Check that preparation
findings, timeouts and concurrent input changes block retirement. Retain controls
for dirty paths, containment, branch identity, ancestry, outputs and host ownership.

For fan-out changes, run focused tests and typecheck locally and recommend full
hosted validation through the [handoff](../AGENTS.md#tool-execution-and-validation).
