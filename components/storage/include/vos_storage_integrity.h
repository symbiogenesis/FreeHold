// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_STORAGE_INTEGRITY_H
#define VOS_STORAGE_INTEGRITY_H

#include "vos_transactor.h"

enum {
    VOS_BASE_HEADER_BYTES = 16u,
    VOS_BASE_OBJECT_BYTES = VOS_BASE_HEADER_BYTES + VOS_TX_MAX_PAYLOAD +
                            VOS_TX_MAX_KIDS * VOS_TX_DIGEST_BYTES
};

/* The contained owner conveys bytes only. The caller fixes the instance's
 * slot and domain. A successful extent read does not authorize release as
 * part of the booted image. */
struct vos_storage_base_object {
    uint32_t length;
    uint8_t bytes[VOS_BASE_OBJECT_BYTES];
};

struct vos_storage_typed_store;
struct vos_storage_typed_key;

int vos_storage_fs_entry(const struct vos_storage_typed_store *store,
                         uint32_t assigned_slot, uint64_t caller_domain,
                         const struct vos_storage_typed_key *key,
                         const uint8_t *ciphertext, size_t ciphertext_length,
                         struct vos_storage_base_object *reply);

/* The caller supplies the protected boot root, requested address and depth
 * bound independently of the untrusted witness and objects. Hand off a
 * stable, disjoint span of object_count objects for the duration of the
 * call. Output and length are disjoint and unchanged on refusal. */
enum vos_tx_status vos_storage_integrity_read_entry(
    const struct vos_tx_hash *boot_root, const struct vos_tx_hash *requested,
    uint32_t walk_depth, const struct vos_tx_path_witness *witness,
    const struct vos_storage_base_object *objects, size_t object_count,
    uint8_t *out, size_t capacity, size_t *out_len);

#endif
