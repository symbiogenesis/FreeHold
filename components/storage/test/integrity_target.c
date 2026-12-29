// SPDX-License-Identifier: Apache-2.0
#include "../src/storage_integrity.c"

/* Keep the public reply and its length in one disjoint output grant.
 * The compiler owns the ninth argument on the inner call. */
struct integrity_reply {
    size_t length;
    uint8_t payload[VOS_TX_MAX_PAYLOAD];
};

_Static_assert(sizeof(struct integrity_reply) == 264u, "scalar reply layout");
_Static_assert(sizeof(struct vos_tx_path_witness) == 516u, "scalar witness layout");
_Static_assert(sizeof(struct vos_storage_base_object) == 788u, "scalar object layout");

int integrity_target(const struct vos_tx_hash *boot, const struct vos_tx_hash *target,
                     uint32_t depth, const struct vos_tx_path_witness *witness,
                     const struct vos_storage_base_object *objects, size_t count,
                     struct integrity_reply *reply, size_t capacity)
{
    return vos_storage_integrity_read_entry(boot, target, depth, witness, objects, count,
                                            reply->payload, capacity, &reply->length);
}

/* The target linker substitutes the protected call for this final body.
 * Keep a refusing definition until the compiler accepts external calls. */
int vos_sha256(const uint8_t *message, size_t length, uint8_t digest[VOS_CRYPTO_DIGEST_BYTES])
{
    return 0;
}
