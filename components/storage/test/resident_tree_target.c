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

static int checked_checkpoint(const struct vos_storage_typed_store *store, uint64_t domain);

/* Recheck the admitted one-leaf tree and its cached plaintext on each read. */
int vos_storage_typed_lookup(const struct vos_storage_typed_store *store,
                             uint64_t domain, const struct vos_storage_typed_key *key,
                             struct vos_storage_extent *extent)
{
    if (key == NULL || key->domain != domain || !checked_checkpoint(store, domain))
        return VOS_TREE_REFUSED;
    const uint8_t *cp = store->active_checkpoint_bytes;
    const uint64_t root = get_le64(cp + 40u);
    const uint8_t *block = store->plain_arena + root * TREE_BLOCK_BYTES;
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    if (!vos_crypto_core_keyed_digest(store->crypto, store->crypto_slot, block, TREE_BLOCK_BYTES, digest) ||
        !equal_bytes_ct(digest, cp + 120u, sizeof(digest))) return VOS_TREE_REFUSED;
    const uint64_t generations[4] = {0u, 0u, store->committed_generation, 0u};
    const struct vos_tree_image image = {
        .geometry = {.fan = 2u, .arena_nodes = 4u, .block_bytes = TREE_BLOCK_BYTES},
        .bytes = store->plain_arena, .length = 4u * TREE_BLOCK_BYTES,
        .generations = generations, .generation_count = 4u
    };
    const struct vos_tree_limits limits = {.height = 0u, .depth_limit = 2u, .visit_limit = 8u};
    return vos_typed_tree_lookup(&image, &limits, root, key, extent);
}

enum {
    ORIGINAL_BYTES = CHECKPOINT_HEADER_BYTES + 8u + 2u * CHECKPOINT_AUTH_BYTES,
    DELETION_BYTES = TREE_CHECKPOINT_BYTES + CHECKPOINT_AUTH_BYTES,
    CHECKPOINT_SPAN = 4u * VOS_STORAGE_BLKDEV_BLOCK_BYTES
};
_Static_assert(DELETION_BYTES + VOS_CRYPTO_DIGEST_BYTES <= CHECKPOINT_SPAN, "checkpoint slot");

static uint64_t candidate_checkpoint(const struct vos_storage_typed_store *store, uint64_t domain,
                                     const uint8_t *cp, size_t length, const uint8_t *mac)
{
    const uint32_t slot = store->crypto_slot;
    const struct vos_storage_typed_checkpoint *active = &store->medium->checkpoint;
    struct vos_crypto_domain_binding binding;
    if (!vos_crypto_core_domain_binding(store->crypto, slot, &binding) ||
        binding.domain_id != domain || binding.key_epoch != store->key_epoch || binding.has_epoch_seal ||
        !vos_crypto_core_verify_commit_mac(store->crypto, slot, cp, length, mac)) return 0u;
    const uint64_t root = get_le64(cp + 40u);
    const uint64_t generation = get_le64(cp + 32u);
    if (get_le64(cp) != TYPED_STORAGE_CHECKPOINT_TAG || get_le32(cp + 8u) != 1u ||
        get_le32(cp + 12u) != VOS_STORAGE_COMMIT_ROLLBACKABLE ||
        active->commit_mode != VOS_STORAGE_COMMIT_ROLLBACKABLE || active->sealed_epoch != 0u ||
        get_le64(cp + 16u) != domain || get_le64(cp + 24u) != binding.key_epoch ||
        generation < 2u || generation > 4u || root != generation - 1u || get_le32(cp + 48u) != 0u ||
        get_le64(cp + 56u) != generation || get_le32(cp + 216u) != 1u ||
        get_le32(cp + 220u) != (generation == 2u ? 0u : 1u) ||
        get_le32(cp + 224u) != 0u || active->snapshot_count != 1u ||
        active->snapshots[0] != get_le64(cp + CHECKPOINT_HEADER_BYTES)) return 0u;
    const uint8_t *auth = cp + length - CHECKPOINT_AUTH_BYTES;
    return get_le32(auth) == 1u && get_le32(auth + 4u) == VOS_NODE_LEAF &&
           get_le64(auth + 8u) == generation ? generation : 0u;
}

static int checked_checkpoint(const struct vos_storage_typed_store *store, uint64_t domain)
{
    if (store == NULL || !store->open || store->crypto == NULL || store->medium == NULL ||
        store->domain_id != domain || store->committed_generation != 3u) return 0;
    return candidate_checkpoint(store, domain, store->active_checkpoint_bytes, TREE_CHECKPOINT_BYTES,
                                store->medium->checkpoint.checkpoint_mac) == store->committed_generation;
}

static uint64_t candidate_slot(const struct vos_storage_typed_store *store, const uint8_t *cp)
{
    /* The unverified header can only choose among three bounded verifier inputs. */
    const uint64_t hint = get_le64(cp + 32u);
    const size_t length = hint == 2u ? ORIGINAL_BYTES : hint == 4u ? DELETION_BYTES : TREE_CHECKPOINT_BYTES;
    const uint64_t generation = candidate_checkpoint(store, store->domain_id, cp, length, cp + length);
    for (size_t i = length + VOS_CRYPTO_DIGEST_BYTES; i < CHECKPOINT_SPAN; ++i)
        if (cp[i] != 0u) return 0u;
    return generation;
}

/* The node tag belongs to the verified checkpoint. The request carries
 * no separate provider-supplied nonce, domain or expected plaintext. */
static int open_root(struct vos_storage_typed_store *store, uint64_t domain, const uint8_t *ciphertext)
{
    if (!checked_checkpoint(store, domain)) return 0;
    const uint8_t *cp = store->active_checkpoint_bytes;
    const uint64_t root = get_le64(cp + 40u);
    const uint8_t *wire = cp + TREE_CHECKPOINT_BYTES - CHECKPOINT_AUTH_BYTES;
    struct vos_storage_block_auth auth = {
        .valid = get_le32(wire), .kind = get_le32(wire + 4u), .generation = get_le64(wire + 8u)
    };
    copy_bytes(auth.tag, wire + 16u, sizeof(auth.tag));
    const struct vos_node_geometry geometry = {
        .fan = 2u, .arena_nodes = 4u, .block_bytes = TREE_BLOCK_BYTES
    };
    return open_node_block_crypto(TYPED_NODE_AAD_TAG, store->crypto, store->crypto_slot,
                                  &geometry, domain, store->key_epoch, root, &auth, ciphertext,
                                  store->plain_arena + root * TREE_BLOCK_BYTES);
}

int vos_crypto_core_open(const struct vos_crypto_core *core, uint32_t slot,
                         const uint8_t nonce[VOS_CRYPTO_NONCE_BYTES],
                         const uint8_t *aad, size_t aad_length,
                         const uint8_t *ciphertext, size_t length,
                         const uint8_t tag[VOS_CRYPTO_TAG_BYTES], uint8_t *plaintext)
{
    uint8_t request[OPEN_NODE_BYTES];
    if (!((length == PAYLOAD_BYTES && aad_length == EXTENT_AAD_BYTES) ||
          (length == TREE_BLOCK_BYTES && aad_length == NODE_AAD_BYTES)) ||
        nonce == NULL || tag == NULL || aad == NULL || ciphertext == NULL || plaintext == NULL) return 0;
    copy_bytes(request, tag, VOS_CRYPTO_TAG_BYTES);
    copy_bytes(request + VOS_CRYPTO_TAG_BYTES, ciphertext, length);
    copy_bytes(request + VOS_CRYPTO_TAG_BYTES + length, nonce, VOS_CRYPTO_NONCE_BYTES);
    copy_bytes(request + OPEN_OVERHEAD + length, aad, aad_length);
    return resident_open(core, slot, request, OPEN_OVERHEAD + length + aad_length, plaintext);
}
