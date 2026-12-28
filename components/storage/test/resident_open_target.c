// SPDX-License-Identifier: Apache-2.0
#include "../src/crypto_core.c"
#include "resident_exchange.h"

/* The read-only fixture holds the public campaign's derived keys. Expand
 * the selected key into private stack storage for this call only. The
 * switcher scrubs the whole stack on return. */
int resident_open(const struct vos_crypto_core *core, uint32_t slot,
                  const uint8_t *request, size_t length, uint8_t *reply)
{
    if (request == NULL || reply == NULL || length != AAD + 56u - TAG) return 0;
    const struct vos_crypto_domain_slot *source = active_slot(core, slot);
    if (source == NULL || source->key_bytes != VOS_CRYPTO_KEY_BYTES_256) return 0;
    struct vos_crypto_core local;
    vos_crypto_core_init(&local, 0u);
    struct vos_crypto_domain_slot *selected = &local.domains[slot];
    if (!aes_expand_key(source->aead_key, source->key_bytes, &selected->aead_schedule)) return 0;
    const uint8_t zero[16] = {0};
    aes_encrypt_with_schedule(&selected->aead_schedule, zero, selected->ghash_subkey);
    selected->provisioned = 1u;
    return vos_crypto_core_open(&local, slot, request + (NONCE - TAG), request + (AAD - TAG),
                                56u, request + (CIPHER - TAG), PAYLOAD_BYTES, request, reply);
}
