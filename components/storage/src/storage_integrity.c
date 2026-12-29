// SPDX-License-Identifier: Apache-2.0
#include "vos_storage_integrity.h"

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static int equal_address(const uint8_t *left, const struct vos_tx_hash *right)
{
    uint8_t diff = 0u;
    for (size_t i = 0u; i < VOS_TX_DIGEST_BYTES; ++i) {
        diff |= (uint8_t)(left[i] ^ right->bytes[i]);
    }
    return diff == 0u;
}

enum vos_tx_status vos_storage_integrity_read_entry(
    const struct vos_tx_hash *boot_root, const struct vos_tx_hash *requested,
    uint32_t walk_depth, const struct vos_tx_path_witness *witness,
    const struct vos_storage_base_object *objects, size_t object_count,
    uint8_t *out, size_t capacity, size_t *out_len)
{
    if (boot_root == NULL || requested == NULL || witness == NULL ||
        objects == NULL || out_len == NULL || (capacity != 0u && out == NULL) ||
        walk_depth > VOS_TX_MAX_WALK_DEPTH) {
        return VOS_TX_ERR_INVALID;
    }
    const uint32_t steps = witness->step_count;
    if (steps > walk_depth) {
        return VOS_TX_ERR_DEPTH;
    }
    if (object_count != steps + 1u) {
        return VOS_TX_ERR_MISSING;
    }

    struct vos_tx_hash path[VOS_TX_MAX_WALK_DEPTH + 1u];
    path[0] = *boot_root;
    for (uint32_t i = 0u; i <= steps; ++i) {
        const uint32_t length = objects[i].length;
        if (length < VOS_BASE_HEADER_BYTES || length > VOS_BASE_OBJECT_BYTES) {
            return VOS_TX_ERR_INVALID;
        }
        /* Authenticate and consume the same private bytes, including the
         * ordered child list of each traversed parent. */
        uint8_t object[VOS_BASE_OBJECT_BYTES];
        for (uint32_t j = 0u; j < length; ++j) {
            object[j] = objects[i].bytes[j];
        }
        struct vos_tx_hash digest;
        if (!vos_sha256(object, length, digest.bytes) ||
            !equal_address(digest.bytes, &path[i])) {
            return VOS_TX_ERR_HASH_MISMATCH;
        }
        const uint8_t magic[] = {'V', 'O', 'S', 'T', 'X', 'O', 'B', '1'};
        for (size_t j = 0u; j < sizeof(magic); ++j) {
            if (object[j] != magic[j]) {
                return VOS_TX_ERR_INVALID;
            }
        }
        const uint32_t payload = read_le32(object + 8u);
        const uint32_t children = read_le32(object + 12u);
        if (payload > VOS_TX_MAX_PAYLOAD || children > VOS_TX_MAX_KIDS ||
            length != VOS_BASE_HEADER_BYTES + payload + children * VOS_TX_DIGEST_BYTES) {
            return VOS_TX_ERR_INVALID;
        }
        if (i == steps) {
            if (!equal_address(digest.bytes, requested)) {
                return VOS_TX_ERR_TARGET_MISMATCH;
            }
            if (payload > capacity) {
                return VOS_TX_ERR_BUFFER;
            }
            for (uint32_t j = 0u; j < payload; ++j) {
                out[j] = object[VOS_BASE_HEADER_BYTES + j];
            }
            *out_len = payload;
            return VOS_TX_OK;
        }

        const struct vos_tx_hash next = witness->steps[i];
        const uint8_t *links = object + VOS_BASE_HEADER_BYTES + payload;
        uint32_t child = 0u;
        while (child < children &&
               !equal_address(links + child * VOS_TX_DIGEST_BYTES, &next)) {
            ++child;
        }
        if (child == children) {
            return VOS_TX_ERR_BAD_LINK;
        }
        for (uint32_t j = 0u; j <= i; ++j) {
            if (equal_address(path[j].bytes, &next)) {
                return VOS_TX_ERR_CYCLE;
            }
        }
        path[i + 1u] = next;
    }
    return VOS_TX_ERR_DEPTH;
}
