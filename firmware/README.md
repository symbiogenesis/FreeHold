# Firmware

The firmware verifies each boot image, records its measurement and transfers
control to the next stage. The [boot-handoff contract](../docs/implementation/contracts/boot-handoff.md)
defines the interfaces and acceptance criteria. The full chain test ends at
a kernel-entry fixture. Authenticated boot of the real system remains
[M7.1 work](../docs/implementation/contracts/boot-roster.md).

## Execution paths

**Host release.** `boot-handoff run` uses the [host driver](harness/rot_stage_main.c)
to run the [root-of-trust release](rot/boot_verify.c) in C. The default verifier
is a test fixture. Pass `--signature-scheme slh256s` for real signature checks.
The [input probe](harness/rot_inputs.s) runs under `verifiedos-rot.json`.
The [M-mode handoff](mmode/handoff.s) and [kernel-entry checks](harness/kernel_entry_fixture.s)
run under `verifiedos.json`.

**Target release.** `boot-handoff release-target` runs the
[compiled release preparation](harness/rot_release_target.c) and SLH verifier
on the modeled root of trust (RoT). The [signature-only test](harness/slh_target.c)
isolates the verifier. See the [verifier guide](crypto/README.md#hosted-target-campaign)
for the scope of that evidence.

**Target chain.** The [chain campaign](../docs/implementation/contracts/boot-handoff.md#9-the-target-chain)
passes captured bytes between single-hart runs. The modeled boot-control
window supplies the boot latch, slot selection, attempt counter and release.
The [chain header](chain/vos_chain.h) defines the shared constants, verdicts,
records and C entry points. The [runtime-only preamble](chain/preamble.s)
stands in for the ROM during watchdog tests.

| Stage | Implementation | What the campaign exercises |
| --- | --- | --- |
| [ROM](../docs/implementation/contracts/boot-handoff.md#95-the-rom) | [C](chain/rom.c), [entry](chain/rom_entry.s), [root table](chain/rot_policy.s) | Read lifecycle, entropy and boot-target state. Verify the RoT runtime with SLH-DSA under the lifecycle root, place it and record its measurement. The emulator loads the ROM program directly. |
| [RoT runtime](../docs/implementation/contracts/boot-handoff.md#96-the-rot-runtime) | [C](chain/runtime.c), [entry](chain/runtime_entry.s), [shared routines](chain/chain_common.c) | Run the bring-up reset table and watchdog, select and count A/B attempts, verify and measure the M-mode image, then release the boot core. The runtime also handles [kernel measurement requests](../docs/implementation/contracts/boot-handoff.md#97-the-item-6-exchange). |
| [M-mode firmware](../docs/implementation/contracts/boot-handoff.md#98-the-m-mode-chain-stage-and-the-kernel-entry) | [C](chain/mmode.c), [entry](chain/mmode_entry.s) | Verify the separately signed [kernel fixture](chain/kernel_stage.s) with ML-DSA-87, place and measure it, check the measurement reply against the request and install the [kernel-entry state](../docs/implementation/contracts/boot-handoff.md#6-the-kernel-entry-and-initial-capability-handoff). |

[Measured boot evidence](../docs/implementation/completion-log.md#m35b-lower-and-compose-the-remaining-measured-boot-chain)
· [Remaining limits](../docs/implementation/contracts/boot-handoff.md#8-open-joins-and-findings)

## Checks

- `boot-handoff layout` checks [image and measurement layouts](include/vos_boot.h)
  and the chain constants against the [harness contract](../docs/implementation/contracts/boot-handoff.md#7-the-harness).
  The [measurement rules](../docs/implementation/contracts/boot-handoff.md#5-measurement-and-the-operations-the-boot-image-calls)
  explain why the host release and target chain record different stages.
- `boot-handoff chain-stage` uses the contained compiler to produce the
  [staged inputs](chain/target/manifest.json), including assembly streams,
  signed images and disposable public keys. `chain-verify` checks them against
  the checkout. Preserve the [frozen verifier sources and compiler identity](../docs/implementation/contracts/boot-handoff.md#913-the-verifier-identity-freeze).
- Use `python tools/run.py boot-handoff <subcommand> --help` for inputs.
  Follow the [output placement rules](../tools/README.md#where-a-file-lives-and-which-lane-touches-it)
  for builds and disposable signing material.

The firmware C uses bounded loops and fixed storage. Image-derived lengths
are checked against the composition before use as loop bounds. The
[host harness](../tools/vos/boot_handoff.py) compiles its C units at `-O2`
with `-ffreestanding -fno-builtin`. The [licensing map](../COPYRIGHT.md#the-map)
assigns Apache-2.0 to the original firmware sources and CC-BY-4.0 to this guide.
