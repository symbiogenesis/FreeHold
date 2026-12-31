# Commands that answer on either lane

Generated from `vos/commands.py`; repair with `python tools/run.py check --fix`.
Operational entries exercise handlers; usage entries establish help alone.

| Command | Operational handlers | Usage only |
| --- | --- | --- |
| `prepare` | `prepare python` | n/a |
| `rocq-census` | n/a | `rocq-census --help` |
| `boot` | `boot export-roster-copy`, `boot export-roster-storage`, `boot prepare-fixed-fixture`, `boot roster` | n/a |
| `composer` | `composer bind-sources`, `composer bind-staged-boot-chain`, `composer build-record`, `composer check-build-record`, `composer check-fixed`, `composer check-project`, `composer compare`, `composer compose`, `composer compose-fixed`, `composer export-copy-install`, `composer export-staged-mmode`, `composer fixture`, `composer package-store`, `composer project`, `composer promote`, `composer routes` | n/a |
| `admission` | `admission check-production-record`, `admission emit-reference`, `admission production-record`, `admission record` | n/a |
| `boot-crypto` | `boot-crypto join`, `boot-crypto verify` | n/a |
| `copy-service` | `copy-service prepare-package` | n/a |
| `holdfast-pin` | `holdfast-pin check`, `holdfast-pin packet-package`, `holdfast-pin publish`, `holdfast-pin readiness`, `holdfast-pin status`, `holdfast-pin sync`, `holdfast-pin update` | `holdfast-pin --help`, `holdfast-pin -h` |
| `memory-planner` | `memory-planner check`, `memory-planner contracts`, `memory-planner demo`, `memory-planner plan`, `memory-planner resource-proof`, `memory-planner resources`, `memory-planner solve`, `memory-planner structure-corpus`, `memory-planner verify` | n/a |
| `memory-certificates` | `memory-certificates encode` | n/a |
| `compiler-build` | n/a | `compiler-build --help`, `compiler-build -h` |
| `vector-bitcount` | `vector-bitcount check`, `vector-bitcount emit` | `vector-bitcount --help`, `vector-bitcount -h` |
| `boot-handoff` | `boot-handoff chain-join`, `boot-handoff layout` | n/a |
| `model` | `model asm`, `model config-keys`, `model freeze-emit`, `model validate-config` | n/a |
| `rtl` | `rtl filelist`, `rtl provenance` | n/a |
| `oracle` | `oracle emit`, `oracle list` | n/a |
| `seed` | `seed list` | n/a |
| `placement` | `placement admit`, `placement check`, `placement export`, `placement search` | n/a |
| `kernel` | `kernel reader` | n/a |
| `testrig` | `testrig adapt`, `testrig bmc`, `testrig protocol` | n/a |
| `proofs` | `proofs headers` | n/a |
