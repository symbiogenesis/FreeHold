# System components

Each component's README links to its interface, implementation and tests.
The [C language profile](../docs/implementation/c-language-profile.md) explains
which language features the host and target builds support.

| Area | Components |
| --- | --- |
| Boot and platform control | [Supervisor](supervisor/), [environmental sensors](env-sensors/) |
| Memory and I/O | [Copy service](copy-service/), [DMA service](dma-service/), [elastic pool](pool/), [object router](router/) |
| Storage and recovery | [Storage](storage/), [update transactor](transactor/), [backup](backup/), [trusted backup screens](trusted-screen/), [semantic checkpoints](checkpoint/), [deterministic replay](replay/) |
| Attestation and custody | [Attested TLS](attested-tls/), [session custody](session-custody/), [witness validation](witness-validator/) |
| Application execution | [Wasm host](wasm-host/), [inference admission](inference-admission/), [compatibility workflow](compat-workflow/) |
| Composition and self-hosting | [Device generation](device-generation/), [resident toolchain](resident-toolchain/) |

Shared declarations live in [interfaces/](../interfaces/), Gallina models in
[proofs/](../proofs/), and repository-wide test drivers in [tools/tests/](../tools/tests/).

## Running component tests

Pass the test module name from the component guide to `test --only`.
For example, run the checkpoint tests from the checkout root with
`python tools/run.py test --only test_semantic_checkpoint` on Windows or
`python3 tools/run.py test --only test_semantic_checkpoint` on Linux or in WSL.

Both hosts run the portable cases, such as Python reference comparisons and
source checks. Run the same selection on Linux for the native C17 cases,
including sanitizer and mutation checks where provided. Each linked test
driver lists its cases and platforms. See the [tool guide](../tools/README.md)
for setup and the [check schedule](../tools/README.md#check-scheduling-during-fan-out)
for local and hosted validation.
