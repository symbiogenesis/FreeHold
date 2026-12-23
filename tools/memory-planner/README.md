# FreeHold planner build inputs

Make portable planner changes in [ArenaPlan](https://github.com/symbiogenesis/ArenaPlan).
FreeHold [prepares and verifies the package](../README.md#updating-arenaplan)
from the [pinned Git commit](arenaplan.json) in an ignored directory under
`out/arenaplan/`. The [portable interface](../../docs/implementation/portable-memory-planner.md)
describes placement and evidence. This directory holds FreeHold's dependency
pins and Cargo override. FreeHold builds the [native interfaces](https://github.com/symbiogenesis/ArenaPlan/tree/5f991abdfae7ce2f3436ea304730bdbc21589964/arenaplan/native)
in an isolated guest directory.

| Optional command | What FreeHold supplies | What ArenaPlan supplies |
| --- | --- | --- |
| `memory-planner demo-tflm` | [Guest directory and logs](../vos/memory_planner_adapters.py#tflm_demo) | Interface pins, offline plan consumer and example |
| `memory-candidates plan` | [Source pin](idealloc.json), [Cargo override](idealloc.Cargo.lock) and [build checks](../../docs/implementation/static-memory/candidates.md) | Candidate adapter and Rust bridge |
| `memory-certificates certify` | [Checker and producer pins](certificates.json), [execution and evidence policy](../../docs/implementation/static-memory/certificates.md) | Encoding, replay and checker I/O |

Python callers use `arenaplan.adapters` directly for MiniMalloc and ExecuTorch.
The [ArenaPlan adapter guide](https://github.com/symbiogenesis/ArenaPlan/blob/5f991abdfae7ce2f3436ea304730bdbc21589964/docs/adapters.md)
covers those interfaces and their limits. External frameworks and solvers stay
outside the production image.
