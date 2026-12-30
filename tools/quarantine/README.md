# The Quarantine

## What is here

| Path | What it is |
| --- | --- |
| [freeze.py](freeze.py) | Freeze corpus, recipe, region classes, refusals, reports and [freeze gate predicates](../../docs/implementation/contracts/freeze-measurement.md#9-the-freeze-gate) |
| [freeze-report.py](freeze-report.py) | CLI for the [freeze instrument](freeze.py) |
| [banks.py](banks.py) | Second-class bank grants from the shipped composition and exploration contract |
| [bank-dse.py](bank-dse.py) | CLI scoring candidate bank counts from available inputs |
| [release_dossier.py](release_dossier.py) | Structural scalar release-dossier fixture closure, with independent expectation and complete dependency identities; no production verdict |
| [checks/](checks/) | K-77 and K-58 check the freeze and bank-count instruments against their contracts |
| [check-rules.md](check-rules.md) | Registry checked in both directions against [checks/](checks/) |
| [tests/](tests/) | Discovered unit tests, including one seeded defect per freeze predicate |
| [gate.py](gate.py) | Rules, enumeration floors, registry, one mutant per rule and all tests |

The two normative derived views live in [docs/](../../docs/). The views group
checks freeze measurements against the register, and K-70 checks R-15-014a's
closed delta. K-55 checks bank-count exploration.
[Freeze measurements](../../docs/implementation/contracts/freeze-measurement.md) · [Bank-count exploration](../../docs/hardware/bank-count-dse-contract.md)

## How it is run

Use `run.py`'s environment. Windows uses `out/venv-win32/Scripts/python.exe` with
`$env:PYTHONUTF8 = '1'` for reports and children. Linux uses `bin/python`.
Run from the checkout root or pass the script's absolute path.
[Environment paths](../README.md#where-a-file-lives-and-which-lane-touches-it)

```console
$ python tools/quarantine/gate.py           # rules, floors, registry, mutants, and tests
$ python tools/quarantine/bank-dse.py       # score candidate second-class bank counts
$ python tools/quarantine/freeze-report.py  # human-readable freeze report
$ python tools/quarantine/freeze-report.py --json      # JSON record for the manual freeze gate
$ python tools/quarantine/freeze-report.py --markdown  # Markdown report for review
```

Ordinary `run.py` landings skip this gate. Run it for edits here or to either
contract, and when un-quarantining an instrument. [Dispatcher](../run.py)

## Why they are not in the landing loop

- **Freeze.** `run.py model freeze-emit` produces the link map and encoded image. The [sidecar](../../docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema) awaits M1.2's backend and M1.8b's post-M8a sweep. Checks that need missing symbols stay pending.
- **Bank count.** R5 physical macro measurements supply two droop-envelope coefficients (R-15-247p). Composition records `qualified: false` (R-15-247m).
- **Release dossier.** The [scalar checkpoint](../../docs/implementation/contracts/product-gate.md#7-bounded-scalar-dossier-closure-reader) validates a structural fixture only. Actual admission, proof replay, physical qualification, workload witnesses, independent authenticated review, and promotion remain Q50a's separate obligations.

## What un-quarantines them, and when

| Instrument | Milestone | Un-quarantine condition |
| --- | --- | --- |
| Freeze analyzer and K-77 | **M1.8b** after M8a and M1.4′ | Run `run.py model freeze-emit` first, even in a fresh checkout. `freeze-report.py` must report fewer than three [required inputs](../../docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema) absent. The backend sidecar enables real measurements and K-77's return. |
| Bank-count instrument and K-58 | **R4** and **R5** | After both milestones, `bank-dse.py` reports no pending droop coefficient and the composition has `qualified: true`. |
| Scalar dossier reader | **Q50a** | A separately reviewed real-input replay and release decision must satisfy R-18-004f. The fixture reader cannot supply the release verdict. |

For instruments with checker rules, return the module and check to `tools/` and `tools/vos/`, the rule to `tools/check-registry.json`, the mutants to selftest and floors to `floors`. [Generated rules](../check-rules.md) · [Selftest](../vos/cli/selftest.py)

## The one rule that makes this a quarantine and not a folder

**K-83** forbids imports from `quarantine` in tracked Python elsewhere under
`tools/`. It also forbids paths into this directory except in the
[check](../vos/checks/meta.py#_quarantine) and its [mutation tests](../vos/cli/selftest.py).
Quarantined tools may use [shared libraries](../vos/) and [test helpers](../tests/).
