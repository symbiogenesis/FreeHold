// SPDX-License-Identifier: Apache-2.0
/* The protected linker replaces this refusing definition with the verifier
 * import. The sender never gets a commit-key signing entry. */
int vos_crypto_core_verify_commit_mac(const struct vos_crypto_core *core, uint32_t slot,
                                      const uint8_t *record, size_t length,
                                      const uint8_t expected[VOS_CRYPTO_DIGEST_BYTES])
{
    return 0;
}

/* A single bounded byte string keeps all input grants read-only across
 * the switch. This definition too is replaced by a sentry import. */
int resident_open(const struct vos_crypto_core *core, uint32_t slot,
                  const uint8_t *request, size_t length, uint8_t *reply)
{
    return 0;
}

/* The two admitted reservations use the same one-leaf, rollbackable tree.
 * The native publisher supplies the checkpoint wire bytes and the already
 * opened block. Authenticate both here on each lookup. */
int vos_storage_typed_lookup(const struct vos_storage_typed_store *store,
                             uint64_t domain, const struct vos_storage_typed_key *key,
                             struct vos_storage_extent *extent)
{
    if (store == NULL || !store->open || store->crypto == NULL || store->medium == NULL ||
        store->domain_id != domain || key == NULL || key->domain != domain) return VOS_TREE_REFUSED;
    const uint32_t slot = store->crypto_slot;
    const uint8_t *cp = store->active_checkpoint_bytes;
    const struct vos_storage_typed_checkpoint *active = &store->medium->checkpoint;
    struct vos_crypto_domain_binding binding;
    if (!vos_crypto_core_domain_binding(store->crypto, slot, &binding) ||
        binding.domain_id != domain || binding.has_epoch_seal ||
        !vos_crypto_core_verify_commit_mac(store->crypto, slot, cp, TREE_CHECKPOINT_BYTES,
                                           active->checkpoint_mac)) return VOS_TREE_REFUSED;
    const uint64_t root = get_le64(cp + 40u);
    const uint64_t generation = get_le64(cp + 32u);
    if (get_le64(cp) != TYPED_STORAGE_CHECKPOINT_TAG || get_le32(cp + 8u) != 1u ||
        get_le32(cp + 12u) != VOS_STORAGE_COMMIT_ROLLBACKABLE ||
        active->commit_mode != VOS_STORAGE_COMMIT_ROLLBACKABLE || active->sealed_epoch != 0u ||
        get_le64(cp + 16u) != domain || get_le64(cp + 24u) != binding.key_epoch ||
        generation != store->committed_generation || root != 2u || get_le32(cp + 48u) != 0u ||
        get_le64(cp + 56u) != 3u || get_le32(cp + 216u) != 1u || get_le32(cp + 220u) != 1u ||
        get_le32(cp + 224u) != 0u || active->snapshot_count != 1u ||
        active->snapshots[0] != get_le64(cp + CHECKPOINT_HEADER_BYTES)) return VOS_TREE_REFUSED;
    const uint8_t *auth = cp + TREE_CHECKPOINT_BYTES - CHECKPOINT_AUTH_BYTES;
    if (get_le32(auth) != 1u || get_le32(auth + 4u) != VOS_NODE_LEAF ||
        get_le64(auth + 8u) != generation) return VOS_TREE_REFUSED;
    const uint8_t *block = store->plain_arena + root * TREE_BLOCK_BYTES;
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    if (!vos_crypto_core_keyed_digest(store->crypto, slot, block, TREE_BLOCK_BYTES, digest) ||
        !equal_bytes_ct(digest, cp + 120u, sizeof(digest))) return VOS_TREE_REFUSED;
    const uint64_t generations[4] = {0u, 0u, generation, 0u};
    const struct vos_tree_image image = {
        .geometry = {.fan = 2u, .arena_nodes = 4u, .block_bytes = TREE_BLOCK_BYTES},
        .bytes = store->plain_arena, .length = 4u * TREE_BLOCK_BYTES,
        .generations = generations, .generation_count = 4u
    };
    const struct vos_tree_limits limits = {.height = 0u, .depth_limit = 2u, .visit_limit = 8u};
    return vos_typed_tree_lookup(&image, &limits, root, key, extent);
}

int vos_crypto_core_open(const struct vos_crypto_core *core, uint32_t slot,
                         const uint8_t nonce[VOS_CRYPTO_NONCE_BYTES],
                         const uint8_t *aad, size_t aad_length,
                         const uint8_t *ciphertext, size_t length,
                         const uint8_t tag[VOS_CRYPTO_TAG_BYTES], uint8_t *plaintext)
{
    uint8_t request[AAD + 56u - TAG];
    if (length != PAYLOAD_BYTES || aad_length != 56u || nonce == NULL || tag == NULL ||
        aad == NULL || ciphertext == NULL || plaintext == NULL) return 0;
    copy_bytes(request, tag, VOS_CRYPTO_TAG_BYTES);
    copy_bytes(request + (CIPHER - TAG), ciphertext, length);
    copy_bytes(request + (NONCE - TAG), nonce, VOS_CRYPTO_NONCE_BYTES);
    copy_bytes(request + (AAD - TAG), aad, aad_length);
    return resident_open(core, slot, request, sizeof(request), plaintext);
}
