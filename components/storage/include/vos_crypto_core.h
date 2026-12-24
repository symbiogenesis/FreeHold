// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_CRYPTO_CORE_H
#define VOS_CRYPTO_CORE_H

#include "vos_crypto_client.h"

enum {
    VOS_CRYPTO_KEY_BYTES_128 = 16u,
    VOS_CRYPTO_KEY_BYTES_192 = 24u,
    VOS_CRYPTO_KEY_BYTES_256 = 32u,
    VOS_CRYPTO_BLOCK_BYTES = 16u
};

struct vos_crypto_aes_schedule {
    uint32_t nr;
    uint8_t round_keys[15u * VOS_CRYPTO_BLOCK_BYTES];
};

struct vos_crypto_domain_slot {
    uint32_t provisioned;
    uint32_t key_bytes;
    uint64_t domain_id;
    uint64_t key_epoch;
    uint8_t aead_key[VOS_CRYPTO_KEY_BYTES_256];
    uint8_t dedup_key[VOS_CRYPTO_DIGEST_BYTES];
    uint8_t commit_key[VOS_CRYPTO_DIGEST_BYTES];
    struct vos_crypto_aes_schedule aead_schedule;
    uint8_t ghash_subkey[VOS_CRYPTO_BLOCK_BYTES];
#ifdef VOS_STORAGE_TARGET
    /* Name the scalar ABI's tail padding for the typed erasure path. */
    uint32_t reserved;
#endif
};

#ifdef VOS_STORAGE_TARGET
_Static_assert(sizeof(struct vos_crypto_domain_slot) == 384u, "scalar crypto slot stride");
_Static_assert(offsetof(struct vos_crypto_domain_slot, reserved) == 380u, "slot tail");
#endif

struct vos_crypto_epoch_seal {
    uint64_t domain_id;
    uint64_t key_epoch;
    uint64_t epoch;
    uint8_t root[VOS_CRYPTO_DIGEST_BYTES];
};

struct vos_crypto_core {
    struct vos_crypto_domain_slot domains[VOS_CRYPTO_MAX_DOMAINS];
    /* Nonsecret cache invalidation for this core lifetime; never reused by unlock. */
    uint64_t domain_context[VOS_CRYPTO_MAX_DOMAINS];
    uint64_t rot_epoch_counter;
    uint64_t rot_epoch_ceiling;
    uint32_t epoch_sealed;
    uint32_t epoch_sealed_mask;
    /* RoT-owned state survives domain key lock/erase, scoped to its admitted slot. */
    struct vos_crypto_epoch_seal sealed_epochs[VOS_CRYPTO_MAX_DOMAINS];
};

int vos_sha256(const uint8_t *message, size_t length,
               uint8_t digest[VOS_CRYPTO_DIGEST_BYTES]);

int vos_hmac_sha256(const uint8_t *key, size_t key_length,
                    const uint8_t *message, size_t message_length,
                    uint8_t mac[VOS_CRYPTO_DIGEST_BYTES]);

int vos_aes_encrypt_block(const uint8_t *key, size_t key_bytes,
                          const uint8_t input[VOS_CRYPTO_BLOCK_BYTES],
                          uint8_t output[VOS_CRYPTO_BLOCK_BYTES]);

int vos_aes_decrypt_block(const uint8_t *key, size_t key_bytes,
                          const uint8_t input[VOS_CRYPTO_BLOCK_BYTES],
                          uint8_t output[VOS_CRYPTO_BLOCK_BYTES]);

int vos_aes_gcm_encrypt(const uint8_t *key, size_t key_bytes,
                        const uint8_t *iv, size_t iv_length,
                        const uint8_t *aad, size_t aad_length,
                        const uint8_t *plaintext, size_t length,
                        uint8_t *ciphertext,
                        uint8_t tag[VOS_CRYPTO_TAG_BYTES]);

int vos_aes_gcm_open(const uint8_t *key, size_t key_bytes,
                     const uint8_t *iv, size_t iv_length,
                     const uint8_t *aad, size_t aad_length,
                     const uint8_t *ciphertext, size_t length,
                     const uint8_t tag[VOS_CRYPTO_TAG_BYTES],
                     uint8_t *plaintext);

void vos_crypto_core_init(struct vos_crypto_core *core,
                          uint64_t rot_epoch_ceiling);

int vos_crypto_core_unlock_domain(struct vos_crypto_core *core, uint32_t slot,
                                  uint64_t domain_id, uint64_t key_epoch,
                                  const uint8_t *master_key, size_t key_bytes);

int vos_crypto_core_lock_domain(struct vos_crypto_core *core, uint32_t slot);

void vos_crypto_core_erase_all(struct vos_crypto_core *core);

#endif
