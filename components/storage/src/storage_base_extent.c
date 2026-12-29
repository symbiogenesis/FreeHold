// SPDX-License-Identifier: Apache-2.0
#include "vos_storage_integrity.h"
#include "vos_storage_publish.h"

_Static_assert((unsigned)VOS_BASE_OBJECT_BYTES <= (unsigned)VOS_STORAGE_TYPED_MAX_EXTENT_BYTES,
               "one canonical base object must fit in a typed extent");

int vos_storage_fs_entry(const struct vos_storage_typed_store *store,
                         uint32_t assigned_slot, uint64_t caller_domain,
                         const struct vos_storage_typed_key *key,
                         const uint8_t *ciphertext, size_t ciphertext_length,
                         struct vos_storage_base_object *reply)
{
    size_t length = 0u;
    if (store == NULL || key == NULL || ciphertext == NULL || reply == NULL ||
        (assigned_slot != VOS_CRYPTO_DOMAIN_SYSTEM && assigned_slot != VOS_CRYPTO_DOMAIN_USER) ||
        store->crypto_slot != assigned_slot || key->domain != caller_domain ||
        ciphertext_length < VOS_BASE_HEADER_BYTES ||
        ciphertext_length > VOS_BASE_OBJECT_BYTES ||
        !vos_storage_typed_read_extent(store, caller_domain, key, ciphertext,
                                       ciphertext_length, reply->bytes,
                                       sizeof(reply->bytes), &length)) {
        return 0;
    }
    for (size_t i = length; i < sizeof(reply->bytes); ++i) {
        reply->bytes[i] = 0u;
    }
    reply->length = (uint32_t)length;
    return 1;
}
