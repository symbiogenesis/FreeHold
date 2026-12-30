# DMA Ring Service

The [DMA service](src/dma_service.c) checks each transfer before handing it to
the device. Its [C17 API](include/vos_dma_service.h) uses caller-owned slots,
segment buffers, session table and configuration.
[Ring model](../../proofs/RingContract.v) · [Service model](../../proofs/CopyRingService.v)

## Validation <a id="files"></a>

The [test driver](../../tools/tests/test_dma_service.py) reads the `ring_dma`
bounds from [ring-reference.json](../../interfaces/ring-reference.json)
and writes `dma_service_config.h` in the build directory for the
[native controls](test/test_dma_service.c). Use the
[component test commands](../README.md#running-component-tests) with
`test_dma_service`.

## Typed reply replay

The [typed DMA pilot contract](../../docs/implementation/contracts/service-authoring.md#typed-dma-reply-pilot)
uses a generated `stream_to_device` binding and the service's existing ring
slots. The [reaction fixture](test/replay_dma_reactions.c) sends the same
synthetic event sequence to two builds under the DMA native controls. It
checks the decision, terminal reply, slot state, held capability count and
occupancy at each step. It covers a full ring, cancellation before and at
commit, duplicate completion, same-generation reuse of both a request ID and
its slot, reset with live work, and accept-time invalidation of a submitted
request's session entry.

Generate the pilot's C header with `python tools/run.py ring dma-header PATH`,
using `vos_dma_stream_to_device.h` as the filename in the build include directory.
Compile [the adapter](src/dma_reaction.c) alongside the DMA service.

The [campaign](../../tools/tests/test_dma_service.py) builds the reference and
a candidate with the submission-identity guard removed. It requires the first
differing observation to be the late completion after same-generation slot
reuse. The fixture runs under strict host C17 and ASan/UBSan. It supplies
component-level evidence for the pilot's explicit device events.

## Scope and boundaries

- **Submission.** `vos_dma_submit` checks the generation, available slots,
  request ID uniqueness among live requests, direction permissions
  (load for `to_server`, store for `to_client`), segment limits,
  capability bounds and total length. Later operations use only the private
  snapshot of the validated descriptor and segments.
- **Cancellation.** Before `commit_index`, cancellation releases the held
  capabilities and returns `VOS_DMA_CANCELED`. At or beyond that point it
  returns `VOS_DMA_TOO_LATE`. Normal completion releases capabilities before
  slot reclamation.
- **Reset.** The service checks quiescence in every state. Missing or
  expired quiescence triggers fail-stop. A successful reset advances the
  generation and invalidates earlier requests.
