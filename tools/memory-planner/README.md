# FreeHold planner build inputs

Make portable planner changes in [ArenaPlan](https://github.com/symbiogenesis/ArenaPlan).
FreeHold [imports a reviewed revision](../README.md#updating-arenaplan)
and checks the [pin](arenaplan.json) offline. The [portable interface](../../docs/implementation/portable-memory-planner.md)
describes placement and evidence. This directory holds FreeHold's pins
and Cargo override. Native tools run in an isolated guest build directory.

| Optional command | What FreeHold supplies | What ArenaPlan supplies |
| --- | --- | --- |
| `memory-planner demo-tflm` | [Guest directory and logs](../vos/memory_planner_adapters.py#tflm_demo) | [Interface pins](../arenaplan/native/interfaces.json), [offline plan consumer](../arenaplan/native/tflm_checked_plan.h) and [example](../arenaplan/native/tflm_demo.cpp) |
| `memory-candidates plan` | [Source pin](idealloc.json), [Cargo override](idealloc.Cargo.lock) and [build checks](../../docs/implementation/static-memory/candidates.md) | [Candidate adapter](../arenaplan/idealloc.py) and [Rust bridge](../arenaplan/native/idealloc/bridge.rs) |
| `memory-certificates certify` | [Checker and producer pins](certificates.json), [execution and evidence policy](../../docs/implementation/static-memory/certificates.md) | [Encoding and replay](../arenaplan/certificates.py) and [checker I/O](../arenaplan/native/certificates/checker_main.cpp) |

The [FreeHold adapter imports](../vos/memory_planner_adapters.py) also expose
MiniMalloc and ExecuTorch to existing Python callers. The
[ArenaPlan adapter guide](https://github.com/symbiogenesis/ArenaPlan/blob/main/docs/adapters.md)
covers the API and its limits. External framework implementations and solvers
stay outside the production image.
