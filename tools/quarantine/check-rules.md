# The Quarantined Rules

These rules check the deferred freeze and bank-count instruments. Run them
through [gate.py](gate.py).

## Why there are two registries

The instruments and their checks run separately while the measurements await
M8a and R5. The quarantine gate runs the rules, enumeration floors and seeded
mutants. K-83 enforces the dependency boundary in the
[main checker registry](../check-rules.md).

## The rules

| Rule | Group | Passing means | Ground |
| --- | --- | --- | --- |
| K-58 | banks | The contract and composition name the same second-class bank grant. It is a declared candidate, and each coefficient matches the qualification state. | R-15-247p, R-15-247g, R-15-014a (viii), R-15-247m. The droop constraint requires qualified measurements. |
| K-77 | freeze | The analyzer and contract declare the same corpus members, recipe steps, operand classes, region classes, refusal reasons, decisions, report blocks, parameters and manual freeze gate predicates, each declared once. The corpus-to-decision feeds and per-decision parameter bindings match, and the [region-class section](../../docs/implementation/contracts/freeze-measurement.md#5-admitted-region-classes) gives the correct refusal-reason count. | R-15-014a, R-18-003c, M0.11, M1.8. The rule requires a tracked contract and nonempty enumerations and relations. It reports discrepancies for review. |

## What a passing run here does not decide

The same review boundaries declared in [the main checker registry](../check-rules.md#what-a-passing-run-does-not-decide) apply here:

- K-58 is a pattern-class check and K-77 is a name-class bidirectional set and relation check. Passing means the instruments and contracts agree on their declared sets, not that the candidate bank counts, pending coefficients, or freeze measurements are the right ones.
- The [milestone conditions](README.md#what-un-quarantines-them-and-when)
  govern when the instruments return to the main checker.
