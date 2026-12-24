// SPDX-License-Identifier: Apache-2.0
#include "vos_storage_typed_pio.h"

#include "vos_storage_wire.h"

#ifdef VOS_STORAGE_TARGET
extern unsigned long cgetaddr(const void *pointer);
#endif

_Static_assert((uint64_t)VOS_NODE_NONCE_MAX_ID >=
               VOS_STORAGE_TYPED_MAX_ARENA_NODES + VOS_STORAGE_MAX_BATCH - 1u,
               "extent nonce coordinates must clear the node arena");

static size_t end_of_block(size_t end, size_t block_bytes, size_t capacity)
{
    const size_t rounded = ((end + block_bytes - 1u) / block_bytes) * block_bytes;
    return rounded < capacity ? rounded : capacity;
}

static int recover_extent_boundary(
    struct vos_storage_typed_pio *pio, const struct vos_storage_typed_store *store,
    uint64_t base, size_t block_bytes)
{
    size_t end = pio->extent_length;
    while (end != 0u && pio->extent_backing[end - 1u] == 0u) {
        --end;
    }
    const struct vos_storage_typed_medium *medium = store->medium;
    const struct vos_node_geometry *geometry = &medium->geometry;
    for (uint64_t id = 0u; id < store->committed_used; ++id) {
        const struct vos_storage_block_auth *auth = &medium->checkpoint.auth[id];
        if (!auth->valid || auth->kind != VOS_NODE_LEAF) {
            continue;
        }
        struct vos_typed_node node = {0};
        if (!vos_typed_node_decode(geometry, id, auth->generation,
                                   store->plain_arena + id * geometry->block_bytes,
                                   geometry->block_bytes, &node)) {
            return 0;
        }
        for (uint32_t i = 0u; i < node.count; ++i) {
            const struct vos_storage_extent *extent = &node.extents[i];
            if (extent->block_address < base || extent->block_address - base >
                (pio->extent_length - 1u) / block_bytes) {
                return 0;
            }
            const size_t offset = (size_t)(extent->block_address - base) * block_bytes;
            if (extent->byte_length > pio->extent_length - offset ||
                extent->byte_length > VOS_STORAGE_TYPED_MAX_EXTENT_BYTES) {
                return 0;
            }
            if (extent->byte_length != 0u && offset + (size_t)extent->byte_length > end) {
                end = offset + (size_t)extent->byte_length;
            }
        }
    }
    pio->protected_extent_bytes = end_of_block(end, block_bytes, pio->extent_length);
    pio->staged_extent_bytes = pio->protected_extent_bytes;
    return 1;
}

static int write_span(
    struct vos_storage_typed_pio *pio, uint64_t first_block,
    const struct vos_storage_typed_device_span *span)
{
    const size_t block_bytes = pio->profile->block_bytes;
    for (size_t i = 0u; i < span->block_count; ++i) {
        const size_t block = span->first_block + i;
        uint8_t *prior = pio->snapshot + block * block_bytes;
        const uint8_t *next = pio->encoding + block * block_bytes;
        if (!equal_bytes_ct(prior, next, block_bytes)) {
            if (vos_storage_pio_write(pio->device, first_block + block, next, block_bytes) !=
                VOS_STORAGE_PIO_OK) {
                return 0;
            }
            copy_bytes(prior, next, block_bytes);
        }
    }
    return 1;
}

static int persist(void *context, const struct vos_storage_typed_medium *medium)
{
    struct vos_storage_typed_pio *pio = context;
    const struct vos_storage_typed_attempt *attempt = &pio->bound_store->attempt;
    if (attempt->staged && (attempt->spec.op_kind == VOS_STORAGE_OP_INSERT ||
                            attempt->spec.op_kind == VOS_STORAGE_OP_INSERT_BATCH) &&
        attempt->generation != pio->staged_extent_generation) {
        return 0;
    }
    const struct vos_storage_typed_device_profile *profile = pio->profile;
    const uint32_t index = pio->store_index;
    struct vos_storage_typed_device_layout layouts[VOS_STORAGE_TYPED_DEVICE_STORES];
    if (!vos_storage_typed_plan_device(
            profile, pio->device->block_bytes, pio->device->block_count, layouts) ||
        !vos_storage_typed_encode_device_store(
            profile, index, medium, pio->extent_backing, pio->extent_length,
            pio->encoding, pio->volume_bytes)) {
        return 0;
    }

    const struct vos_storage_typed_device_layout *layout = &layouts[index];
    const size_t extent_offset = layout->extents.first_block * profile->block_bytes;
    const uint8_t *durable = pio->snapshot + extent_offset;
    const uint8_t *staged = pio->encoding + extent_offset;
    const size_t protected = pio->protected_extent_bytes;
    const size_t staged_end = pio->staged_extent_bytes;
    if (protected > staged_end || staged_end > pio->extent_length ||
        !equal_bytes_ct(durable, staged, protected) ||
        !equal_bytes_ct(durable + staged_end, staged + staged_end,
                        pio->extent_length - staged_end)) {
        return 0;
    }
    const uint64_t first = profile->stores[index].first_block;
    if (!write_span(pio, first, &layout->nonce) ||
        !write_span(pio, first, &layout->extents)) {
        return 0;
    }
    pio->protected_extent_bytes = staged_end;
    /* Active redo must reach the medium before the checkpoint. Recovered redo
     * remains available until its arena bytes and the reusable marker persist. */
    if (!medium->journal_reusable &&
        (!write_span(pio, first, &layout->redo) ||
         !write_span(pio, first, &layout->journal_state))) {
        return 0;
    }
    if (!write_span(pio, first, &layout->checkpoint) ||
        !write_span(pio, first, &layout->arena)) {
        return 0;
    }
    if (medium->journal_reusable &&
        (!write_span(pio, first, &layout->journal_state) ||
         !write_span(pio, first, &layout->redo))) {
        return 0;
    }
    return write_span(pio, first, &layout->fallback) &&
           vos_storage_pio_flush(pio->device) == VOS_STORAGE_PIO_OK;
}

/* Use only stable private links to live object bases in a disjoint
 * placement. Keep the typed operands at the address observation site.
 * Address comparison cannot establish lifetime or distinguish reopen. */
#ifdef VOS_STORAGE_TARGET
#define SAME_LIVE_BASE(left, right) \
    ((left) != NULL && (right) != NULL && cgetaddr(left) == cgetaddr(right))
#else
#define SAME_LIVE_BASE(left, right) ((left) != NULL && (left) == (right))
#endif

static int bound_to(const struct vos_storage_typed_pio *pio,
                    const struct vos_storage_typed_store *store)
{
    if (pio == NULL || store == NULL || !store->open ||
        !SAME_LIVE_BASE(pio->bound_store, store) || !SAME_LIVE_BASE(store->persistence, pio)) {
        return 0;
    }
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    return 1;
#else
    return store->persist == persist;
#endif
}

#ifdef VOS_STORAGE_FIXED_TYPED_PIO
int vos_storage_typed_pio_bound(const struct vos_storage_typed_store *store)
{
    return store != NULL && bound_to(store->persistence, store);
}

int vos_storage_typed_pio_persist_bound(struct vos_storage_typed_store *store)
{
    return vos_storage_typed_pio_bound(store) && store->medium != NULL &&
           persist(store->persistence, store->medium);
}
#endif

int vos_storage_typed_open_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_medium *medium,
    struct vos_storage_typed_store *store, struct vos_crypto_core *crypto,
    uint32_t crypto_slot)
{
    if (store == NULL) {
        return 0;
    }
    store->open = 0u;
    struct vos_storage_typed_device_layout layouts[VOS_STORAGE_TYPED_DEVICE_STORES];
    if (pio == NULL || pio->device == NULL || pio->store_index >= VOS_STORAGE_TYPED_DEVICE_STORES ||
        pio->snapshot == NULL || pio->encoding == NULL || pio->extent_backing == NULL ||
        medium == NULL || crypto == NULL || pio->open_epoch == UINT64_MAX ||
        !vos_storage_typed_plan_device(
            pio->profile, pio->device->block_bytes, pio->device->block_count, layouts)) {
        return 0;
    }
    const struct vos_storage_typed_device_profile *profile = pio->profile;
    const uint32_t index = pio->store_index;
    const struct vos_storage_typed_device_store_profile *part = &profile->stores[index];
    const size_t block_bytes = profile->block_bytes;
    struct vos_crypto_domain_binding binding;
    if (pio->volume_bytes != part->block_count * block_bytes ||
        pio->extent_length != part->extent_bytes ||
        !vos_crypto_core_domain_binding(crypto, crypto_slot, &binding) ||
        binding.domain_id != part->domain_id) {
        return 0;
    }

    for (size_t block = 0u; block < (size_t)part->block_count; ++block) {
        if (vos_storage_pio_read(pio->device, part->first_block + block,
                                 pio->snapshot + block * block_bytes, block_bytes) !=
            VOS_STORAGE_PIO_OK) {
            return 0;
        }
    }
    if (!vos_storage_typed_reopen_device_store(
            profile, index, pio->snapshot, pio->volume_bytes, medium, store, crypto, crypto_slot)) {
        return 0;
    }
    const size_t extent_offset = layouts[index].extents.first_block * block_bytes;
    copy_bytes(pio->extent_backing, pio->snapshot + extent_offset, pio->extent_length);
    const uint64_t base = part->first_block + layouts[index].extents.first_block;
    if (!recover_extent_boundary(pio, store, base, block_bytes)) {
        store->open = 0u;
        return 0;
    }
#ifdef VOS_STORAGE_FIXED_TYPED_PIO
    store->persistence = pio;
#else
    if (!vos_storage_typed_attach_persistence(store, persist, pio)) {
        store->open = 0u;
        return 0;
    }
#endif
    pio->bound_store = store;
    pio->staged_extent_generation = 0u;
    ++pio->open_epoch;
    return 1;
}

static int read_extent(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint8_t *plaintext_out, size_t plaintext_capacity, size_t *length_out,
    uint8_t *digest_out)
{
    if (!bound_to(pio, store) ||
        key == NULL || length_out == NULL) {
        return 0;
    }
    if (pio->device->requires_reset != 0u) {
        store->open = 0u;
        return 0;
    }
    struct vos_storage_extent extent = {0};
    if (vos_storage_typed_lookup(store, caller_domain, key, &extent) != VOS_TREE_FOUND ||
        extent.byte_length > VOS_STORAGE_TYPED_MAX_EXTENT_BYTES ||
        extent.byte_length > plaintext_capacity ||
        (extent.byte_length != 0u && plaintext_out == NULL)) {
        return 0;
    }

    const struct vos_storage_typed_device_profile *profile = pio->profile;
    struct vos_storage_typed_device_layout layouts[VOS_STORAGE_TYPED_DEVICE_STORES];
    if (!vos_storage_typed_plan_device(
            profile, pio->device->block_bytes, pio->device->block_count, layouts)) {
        return 0;
    }
    const struct vos_storage_typed_device_store_profile *part =
        &profile->stores[pio->store_index];
    const struct vos_storage_typed_device_span span = layouts[pio->store_index].extents;
    const size_t block_bytes = profile->block_bytes;
    const uint64_t first_block = part->first_block + span.first_block;
    if (extent.block_address < first_block ||
        extent.block_address - first_block >= span.block_count) {
        return 0;
    }
    const size_t offset = (size_t)(extent.block_address - first_block) * block_bytes;
    if (extent.byte_length > part->extent_bytes - offset) {
        return 0;
    }

    /* The serialized adapter can stage full blocks in its encoding buffer.
     * Keep the persistence snapshot unchanged during the read. */
    const size_t length = (size_t)extent.byte_length;
    for (size_t at = 0u; at < length; at += block_bytes) {
        if (vos_storage_pio_read(pio->device, extent.block_address + at / block_bytes,
                                 pio->encoding + at, block_bytes) != VOS_STORAGE_PIO_OK) {
            if (pio->device->requires_reset != 0u) {
                store->open = 0u;
            }
            return 0;
        }
    }
    if (!vos_storage_wire_open_typed_extent(
            store, &extent, pio->encoding, length, plaintext_out, plaintext_capacity, length_out)) {
        return 0;
    }
    /* The authenticated open just compared this digest against the full
     * plaintext. Supply the same value to the resident admission. */
    if (digest_out != NULL) {
        copy_bytes(digest_out, extent.content_digest, VOS_CRYPTO_DIGEST_BYTES);
    }
    return 1;
}

int vos_storage_typed_read_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint8_t *plaintext_out, size_t plaintext_capacity, size_t *length_out)
{
    return read_extent(pio, store, caller_domain, key,
                       plaintext_out, plaintext_capacity, length_out, NULL);
}

/* Call after authenticated lookup. A pin in a later checkpoint alone
 * cannot retroactively extend an admission. */
static uint32_t resident_pinned(const struct vos_storage_typed_store *store,
                                uint64_t generation)
{
    const struct vos_storage_typed_checkpoint *cp = &store->medium->checkpoint;
    struct vos_crypto_domain_binding binding;
    if (store->crypto_slot != VOS_CRYPTO_DOMAIN_USER ||
        cp->commit_mode != VOS_STORAGE_COMMIT_ROLLBACKABLE || cp->sealed_epoch != 0u ||
        !vos_crypto_core_domain_binding(store->crypto, store->crypto_slot, &binding) ||
        binding.has_epoch_seal) {
        return 0u;
    }
    for (uint32_t i = 0u; i < cp->snapshot_count; ++i) {
        if (cp->snapshots[i] == generation) {
            return 1u;
        }
    }
    return 0u;
}

/* Bind the admitted payload digest independently of the active tree. A
 * successor might publish different contents at the same six-word key. */
static int resident_root(const struct vos_storage_typed_resident_receipt *receipt,
                         const uint8_t digest[VOS_CRYPTO_DIGEST_BYTES],
                         uint8_t root[VOS_CRYPTO_DIGEST_BYTES])
{
    const struct vos_storage_typed_store *store = receipt->store;
    struct vos_crypto_domain_binding binding;
    uint8_t record[52u + VOS_STORAGE_TYPED_KEY_BYTES + 2u * VOS_CRYPTO_DIGEST_BYTES];
    if (!vos_crypto_core_domain_binding(store->crypto, store->crypto_slot, &binding) ||
        !vos_storage_typed_key_encode(&receipt->key, record + 52u, VOS_STORAGE_TYPED_KEY_BYTES)) {
        return 0;
    }
    put_le64(record, UINT64_C(0x3253455254534f56)); /* VOSTRES2 */
    put_le64(record + 8u, receipt->identity.owner);
    put_le64(record + 16u, receipt->pio->open_epoch);
    put_le64(record + 24u, binding.key_context);
    put_le64(record + 32u, receipt->identity.generation);
    put_le32(record + 40u, store->crypto_slot);
    put_le32(record + 44u, (uint32_t)receipt->length);
    put_le32(record + 48u, receipt->pinned);
    copy_bytes(record + 52u + VOS_STORAGE_TYPED_KEY_BYTES,
               receipt->checkpoint_mac, VOS_CRYPTO_DIGEST_BYTES);
    copy_bytes(record + 52u + VOS_STORAGE_TYPED_KEY_BYTES + VOS_CRYPTO_DIGEST_BYTES,
               digest, VOS_CRYPTO_DIGEST_BYTES);
    return vos_storage_typed_object_digest(store, record, sizeof(record), root);
}

static int publish_resident(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint64_t owner_id, struct vos_resident_owner *owner,
    struct vos_storage_typed_resident_receipt *receipt, int replacing)
{
    if (!bound_to(pio, store) || owner == NULL || receipt == NULL || key == NULL ||
        key->version == 0u || key->domain != caller_domain ||
        (store->crypto_slot != VOS_CRYPTO_DOMAIN_SYSTEM &&
         store->crypto_slot != VOS_CRYPTO_DOMAIN_USER)) {
        return 0;
    }
    uint8_t bytes[VOS_RESIDENT_BYTES];
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    size_t length = 0u;
    if (!read_extent(pio, store, caller_domain, key, bytes, sizeof(bytes), &length, digest)) {
        return 0;
    }
    struct vos_storage_typed_resident_receipt candidate = {
        .pio = pio, .store = store, .medium = store->medium, .crypto = store->crypto,
        .key = *key, .length = length,
        .pinned = resident_pinned(store, store->committed_generation),
        .identity = {
            .owner = owner_id, .domain = caller_domain, .object = key->object,
            .version = key->version, .generation = store->committed_generation,
            .kind = store->crypto_slot == VOS_CRYPTO_DOMAIN_SYSTEM ?
                    VOS_RESIDENT_SYSTEM : VOS_RESIDENT_USER
        }
    };
    copy_bytes(candidate.checkpoint_mac, store->medium->checkpoint.checkpoint_mac,
               VOS_CRYPTO_DIGEST_BYTES);
    const int published = resident_root(&candidate, digest, candidate.identity.root) &&
        (replacing ? vos_resident_replace(owner, &candidate.identity, bytes, length) :
                     vos_resident_publish(owner, &candidate.identity, bytes, length));
    zero_bytes(bytes, sizeof(bytes));
    if (!published) {
        return 0;
    }
    *receipt = candidate;
    return 1;
}

int vos_storage_typed_publish_resident_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    uint64_t owner_id, struct vos_resident_owner *owner,
    struct vos_storage_typed_resident_receipt *receipt)
{
    return publish_resident(pio, store, caller_domain, key, owner_id, owner, receipt, 0);
}

/* Check identity and backing even when closing out a system generation.
 * This check alone gives no read authority under the current checkpoint. */
static int matches_admission(
    const struct vos_storage_typed_resident_receipt *receipt,
    const struct vos_resident_identity *identity, const uint8_t *bytes, size_t length,
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES])
{
    if (receipt == NULL || identity == NULL || length > VOS_RESIDENT_BYTES ||
        length != receipt->length || (length != 0u && bytes == NULL) ||
        !bound_to(receipt->pio, receipt->store) ||
        receipt->pio->device->requires_reset != 0u) {
        return 0;
    }
    const struct vos_storage_typed_store *store = receipt->store;
    const struct vos_storage_typed_key *key = &receipt->key;
    const struct vos_resident_identity *admitted = &receipt->identity;
    if (!SAME_LIVE_BASE(store->medium, receipt->medium) ||
        !SAME_LIVE_BASE(store->crypto, receipt->crypto) ||
        !((store->crypto_slot == VOS_CRYPTO_DOMAIN_USER && admitted->kind == VOS_RESIDENT_USER) ||
          (store->crypto_slot == VOS_CRYPTO_DOMAIN_SYSTEM && admitted->kind == VOS_RESIDENT_SYSTEM)) ||
        identity->owner != admitted->owner || identity->kind != admitted->kind ||
        identity->domain != admitted->domain || identity->object != admitted->object ||
        identity->version != admitted->version || identity->generation != admitted->generation ||
        admitted->domain != key->domain || admitted->object != key->object ||
        admitted->version != key->version ||
        !equal_bytes_ct(identity->root, admitted->root, VOS_CRYPTO_DIGEST_BYTES)) {
        return 0;
    }
    uint8_t root[VOS_CRYPTO_DIGEST_BYTES];
    return vos_storage_typed_object_digest(store, bytes, length, digest) &&
           resident_root(receipt, digest, root) &&
           equal_bytes_ct(root, identity->root, sizeof(root));
}

int vos_storage_typed_replace_resident_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_key *key,
    const struct vos_storage_typed_resident_receipt *prior,
    struct vos_resident_owner *owner, struct vos_storage_typed_resident_receipt *receipt)
{
    if (prior == NULL || SAME_LIVE_BASE(prior, receipt) || owner == NULL || key == NULL ||
        !SAME_LIVE_BASE(prior->pio, pio) || !SAME_LIVE_BASE(prior->store, store) ||
        prior->key.domain != caller_domain ||
        key->space != prior->key.space || key->kind != prior->key.kind ||
        key->object != prior->key.object || key->attribute != prior->key.attribute ||
        key->version <= prior->key.version) {
        return 0;
    }
    const struct vos_resident_backing *old = &owner->common.backing[owner->common.current];
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    return old->occupied && old->accepting &&
           matches_admission(prior, &old->identity, old->bytes, old->length, digest) &&
           publish_resident(pio, store, caller_domain, key, old->identity.owner, owner, receipt, 1);
}

static int verify_resident(
    const struct vos_storage_typed_resident_receipt *receipt,
    const struct vos_resident_identity *identity, const uint8_t *bytes, size_t length,
    int allow_predecessor)
{
    uint8_t digest[VOS_CRYPTO_DIGEST_BYTES];
    if (!matches_admission(receipt, identity, bytes, length, digest)) {
        return 0;
    }
    const struct vos_storage_typed_store *store = receipt->store;
    struct vos_storage_extent extent;
    const int status = vos_storage_typed_lookup(store, identity->domain, &receipt->key, &extent);
    if (status != VOS_TREE_FOUND || extent.byte_length != length ||
        !equal_bytes_ct(digest, extent.content_digest, sizeof(digest))) {
        return 0;
    }
    if (identity->generation == store->committed_generation) {
        return equal_bytes_ct(receipt->checkpoint_mac, store->medium->checkpoint.checkpoint_mac,
                              VOS_CRYPTO_DIGEST_BYTES);
    }
    return allow_predecessor && receipt->pinned == 1u &&
           store->committed_generation > identity->generation &&
           store->committed_generation - identity->generation == 1u &&
           resident_pinned(store, identity->generation);
}

int vos_storage_typed_verify_resident_pio(
    vos_resident_verification verification, const struct vos_resident_identity *identity,
    const uint8_t *bytes, size_t length)
{
    return verify_resident(verification, identity, bytes, length, 0);
}

int vos_storage_typed_verify_retained_pio(
    vos_resident_verification verification, const struct vos_resident_identity *identity,
    const uint8_t *bytes, size_t length)
{
    return verify_resident(verification, identity, bytes, length, 1);
}

int vos_storage_typed_reserve_pio(
    struct vos_storage_typed_pio *pio, struct vos_storage_typed_store *store,
    uint64_t caller_domain, const struct vos_storage_typed_tx_spec *spec,
    const struct vos_storage_typed_pio_payload *payloads, size_t payload_count)
{
    if (!bound_to(pio, store) || store->attempt.reserved || spec == NULL ||
        payloads == NULL || payload_count == 0u || payload_count > VOS_STORAGE_MAX_BATCH ||
        !((spec->op_kind == VOS_STORAGE_OP_INSERT && payload_count == 1u) ||
          (spec->op_kind == VOS_STORAGE_OP_INSERT_BATCH && payload_count == spec->entry_count))) {
        return 0;
    }
    struct vos_storage_typed_device_layout layouts[VOS_STORAGE_TYPED_DEVICE_STORES];
    const struct vos_storage_typed_device_profile *profile = pio->profile;
    if (pio->protected_extent_bytes > pio->extent_length ||
        !vos_storage_typed_plan_device(
            profile, pio->device->block_bytes, pio->device->block_count, layouts)) {
        return 0;
    }
    const size_t block_bytes = profile->block_bytes;
    const uint32_t index = pio->store_index;
    const uint64_t base = profile->stores[index].first_block + layouts[index].extents.first_block;
    size_t end = pio->protected_extent_bytes;
    size_t offsets[VOS_STORAGE_MAX_BATCH];
    struct vos_storage_typed_tx_spec planned = *spec;
    for (size_t i = 0u; i < payload_count; ++i) {
        const size_t length = payloads[i].length;
        if (length > VOS_STORAGE_TYPED_MAX_EXTENT_BYTES || length > pio->extent_length - end ||
            (length != 0u && payloads[i].bytes == NULL)) {
            return 0;
        }
        offsets[i] = length == 0u ? 0u : end;
        end = end_of_block(end + length, block_bytes, pio->extent_length);
        struct vos_storage_extent *descriptor = spec->op_kind == VOS_STORAGE_OP_INSERT ?
            &planned.extent : &planned.entries[i].extent;
        *descriptor = (struct vos_storage_extent){.kind = VOS_NODE_LEAF};
    }
    if (!vos_storage_typed_reserve(store, caller_domain, &planned)) {
        return 0;
    }
    for (size_t i = 0u; i < payload_count; ++i) {
        struct vos_storage_extent *descriptor = spec->op_kind == VOS_STORAGE_OP_INSERT ?
            &store->attempt.spec.extent : &store->attempt.spec.entries[i].extent;
        if (!vos_storage_typed_seal_extent(
                store, base + offsets[i] / block_bytes, VOS_NODE_NONCE_MAX_ID - i,
                store->attempt.generation, VOS_NODE_LEAF, payloads[i].bytes, payloads[i].length,
                pio->extent_backing + offsets[i], descriptor)) {
            store->open = 0u;
            return 0;
        }
    }
    pio->staged_extent_bytes = end;
    pio->staged_extent_generation = store->attempt.generation;
    return 1;
}
