// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_STORAGE_TYPED_PIO_H
#define VOS_STORAGE_TYPED_PIO_H

#include "vos_storage_pio.h"
#include "vos_storage_publish.h"

/* One serialized device owner supplies the bound PIO device, immutable
 * profile and disjoint work buffers. Keep the binding fields fixed and the
 * buffers alive while the recovered store is in use. The mutable
 * extent backing and placement state are maintained by the adapter.
 * Callers must not write to them while the store is open. Initialize
 * open_epoch to zero once and preserve it across every reopen. Discard
 * all reservations and receipts before replacing the adapter. */
struct vos_storage_typed_pio {
    struct vos_storage_pio_device *device;
    const struct vos_storage_typed_device_profile *profile;
    uint32_t store_index;
    uint8_t *snapshot;
    uint8_t *encoding;
    size_t volume_bytes;
    uint8_t *extent_backing;
    size_t extent_length;
    const struct vos_storage_typed_store *bound_store;
    size_t protected_extent_bytes;
    size_t staged_extent_bytes;
    uint64_t staged_extent_generation;
    uint64_t open_epoch;
};

struct vos_storage_typed_pio_payload {
    const uint8_t *bytes;
    size_t length;
};

/* Recover only the selected volume through PIO reads and bind its ordered
 * persistence adapter. Failure leaves the store closed and buffers may change.
 * After any persistence failure discard the store and reopen from the device.
 * The PIO owner's reset and rebind obligations continue to apply. */
int vos_storage_typed_open_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_medium *medium,
    struct vos_storage_typed_store *store, struct vos_crypto_core *crypto,
    uint32_t crypto_slot);

#ifdef VOS_STORAGE_FIXED_TYPED_PIO
/* Fixed durability boundary for the typed publisher. Both sides of the
 * binding must name the same live store. */
int vos_storage_typed_pio_bound(const struct vos_storage_typed_store *store);
int vos_storage_typed_pio_persist_bound(struct vos_storage_typed_store *store);
#endif

/* Read only the authenticated extent's blocks through the open binding.
 * Keep the outputs disjoint from each other, the store and the adapter's
 * buffers. Refusal preserves both outputs. A failure requiring reset closes
 * the store. */
int vos_storage_typed_read_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint8_t *plaintext_out, size_t plaintext_capacity, size_t *length_out);

/* Private to the serialized owner. A receipt is live only for its original
 * open, crypto context and checkpoint. Never accept one from a reader. */
struct vos_storage_typed_resident_receipt {
    const struct vos_storage_typed_pio *pio;
    const struct vos_storage_typed_store *store;
    const struct vos_storage_typed_medium *medium;
    const struct vos_crypto_core *crypto;
    struct vos_storage_typed_key key;
    struct vos_resident_identity identity;
    size_t length;
};

/* Authenticate the exact typed key and copy its complete extent into an
 * empty resident owner. The owner, receipt, key and adapter buffers must
 * be disjoint. Failure leaves the owner and receipt untouched. */
int vos_storage_typed_publish_resident_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint64_t owner_id, struct vos_resident_owner *owner,
    struct vos_storage_typed_resident_receipt *receipt);

/* Completion callback for that receipt. Authenticate the entire backing,
 * including for a zero-length request, without device I/O. */
int vos_storage_typed_verify_resident_pio(
    void *verification, const struct vos_resident_identity *identity,
    const uint8_t *bytes, size_t length);

/* Insert or batch-insert payloads in specification order. Extent descriptors
 * in spec are ignored. Inputs must be disjoint from the store and work buffers.
 * Check the placement before reserving the generation, and seal only after the
 * reservation is durable. On success, use the existing stage and publish calls.
 * Device-backed insert publication requires this reservation.
 * If sealing fails after reservation, reopen the closed store before retrying. */
int vos_storage_typed_reserve_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_tx_spec *spec,
    const struct vos_storage_typed_pio_payload *payloads, size_t payload_count);

#endif
