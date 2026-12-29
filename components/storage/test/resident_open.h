// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_RESIDENT_OPEN_H
#define VOS_RESIDENT_OPEN_H

#include "vos_typed_tree.h"
#include "resident_exchange.h"

/* The two authenticated imports share the order tag, ciphertext, nonce,
 * associated data. The requested width selects both the format and reply. */
enum {
    TREE_BLOCK_BYTES = VOS_NODE_HEADER_BYTES + 2u * VOS_STORAGE_TYPED_ENTRY_BYTES,
    EXTENT_AAD_BYTES = 56u,
    NODE_AAD_BYTES = 48u,
    OPEN_OVERHEAD = VOS_CRYPTO_TAG_BYTES + VOS_CRYPTO_NONCE_BYTES,
    OPEN_EXTENT_BYTES = OPEN_OVERHEAD + PAYLOAD_BYTES + EXTENT_AAD_BYTES,
    OPEN_NODE_BYTES = OPEN_OVERHEAD + TREE_BLOCK_BYTES + NODE_AAD_BYTES
};

_Static_assert(OPEN_NODE_BYTES > OPEN_EXTENT_BYTES, "distinct protected requests");

#endif
