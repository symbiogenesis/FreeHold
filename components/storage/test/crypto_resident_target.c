// SPDX-License-Identifier: Apache-2.0
#include "../src/crypto_core.c"
#include "resident_exchange.h"

/* The harness passes the four native rows as bounded data. Use only the
 * [native campaign's](../host/typed_device.c) public fixture key. */
int crypto_exchange(const uint8_t *rows, uint32_t selected)
{
    struct vos_crypto_core core;
    vos_crypto_core_init(&core, 16u);
    const uint8_t master[32] = {0x57, 0x19, 0x0e};
    if (selected >= 4u) return 12;
    const uint32_t slot = selected / 2u;
    const uint8_t *pair = rows + 2u * slot * ROW_BYTES;
    if (!vos_crypto_core_unlock_domain(&core, slot, row_domain(pair), 1u,
                                       master, sizeof(master))) return 1;
    struct vos_crypto_domain_binding binding;
    if (!vos_crypto_core_domain_binding(&core, slot, &binding) ||
        binding.key_context != 1u || binding.has_epoch_seal) return 2;
    const uint32_t v = selected % 2u;
    const uint8_t *row = pair + v * ROW_BYTES;
    uint8_t opened[PAYLOAD_BYTES];
    uint8_t digest[32];
    if (!vos_crypto_core_open(&core, slot, row + NONCE, row + AAD, 56u,
                              row + CIPHER, sizeof(opened), row + TAG, opened) ||
        !equal_bytes_ct(opened, row, sizeof(opened))) return 3;
    if (!vos_crypto_core_keyed_digest(&core, slot, opened, sizeof(opened), digest) ||
        !equal_bytes_ct(digest, row + DIGEST, sizeof(digest))) return 4;
    if (!vos_crypto_core_keyed_digest(&core, slot, row + RECORD, RECORD_BYTES, digest) ||
        !equal_bytes_ct(digest, row + ROOT, sizeof(digest))) return 5;
    uint8_t damaged[PAYLOAD_BYTES];
    copy_bytes(damaged, row + CIPHER, sizeof(damaged));
    damaged[0] ^= 1u;
    if (vos_crypto_core_open(&core, slot, row + NONCE, row + AAD, 56u,
                             damaged, sizeof(damaged), row + TAG, opened)) return 6;
    for (size_t j = 0u; j < sizeof(opened); ++j)
        if (opened[j] != 0u) return 7;
    uint8_t output[PAYLOAD_BYTES];
    const uint8_t *other = rows + (selected ^ 2u) * ROW_BYTES;
    if (vos_crypto_core_open(&core, slot, other + NONCE, other + AAD, 56u,
                             other + CIPHER, sizeof(output), other + TAG, output)) return 8;
    if (selected % 2u == 0u) {
        if (!vos_crypto_core_lock_domain(&core, slot)) return 9;
    } else {
        vos_crypto_core_erase_all(&core);
    }
    if (vos_crypto_core_domain_binding(&core, slot, &binding)) return 10;
    const struct vos_crypto_domain_slot *cleared = &core.domains[slot];
    if (cleared->key_bytes != 0u || cleared->domain_id != 0u || cleared->key_epoch != 0u ||
        cleared->aead_schedule.nr != 0u || cleared->reserved != 0u) return 11;
    for (size_t i = 0u; i < sizeof(cleared->aead_schedule.round_keys); ++i)
        if (cleared->aead_schedule.round_keys[i] != 0u) return 13;
    for (size_t i = 0u; i < 32u; ++i)
        if (cleared->aead_key[i] != 0u || cleared->commit_key[i] != 0u ||
            cleared->dedup_key[i] != 0u) return 14;
    for (size_t i = 0u; i < 16u; ++i)
        if (cleared->ghash_subkey[i] != 0u) return 15;
    return 0;
}
