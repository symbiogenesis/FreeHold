// SPDX-License-Identifier: Apache-2.0
#include "vos_storage_integrity.h"
#include "vos_storage_publish.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(p) do { if (!(p)) { \
    fprintf(stderr, "storage integrity failed at %d: %s\n", __LINE__, #p); \
    exit(EXIT_FAILURE); \
} } while (0)

static void put_u32(uint8_t *dst, uint32_t value)
{
    for (uint32_t i = 0u; i < 4u; ++i) {
        dst[i] = (uint8_t)(value >> (8u * i));
    }
}

static void encode(const struct vos_tx_object *object, struct vos_storage_base_object *block)
{
    memcpy(block->bytes, "VOSTXOB1", 8u);
    put_u32(block->bytes + 8u, object->payload_len);
    put_u32(block->bytes + 12u, object->kid_count);
    memcpy(block->bytes + 16u, object->payload, object->payload_len);
    block->length = 16u + object->payload_len;
    for (uint32_t i = 0u; i < object->kid_count; ++i) {
        memcpy(block->bytes + block->length, object->kids[i].bytes, VOS_TX_DIGEST_BYTES);
        block->length += VOS_TX_DIGEST_BYTES;
    }
}

static void expect_read(const struct vos_tx_hash *root, const struct vos_tx_hash *target,
                        uint32_t bound, const struct vos_tx_path_witness *witness,
                        const struct vos_storage_base_object *blocks, size_t count,
                        size_t capacity, enum vos_tx_status expected,
                        const uint8_t *payload, size_t length)
{
    uint8_t actual[VOS_TX_MAX_PAYLOAD + 1u];
    uint8_t wanted[sizeof(actual)];
    memset(actual, 0xa5, sizeof(actual));
    memset(wanted, 0xa5, sizeof(wanted));
    size_t written = SIZE_MAX;
    const enum vos_tx_status status = vos_storage_integrity_read_entry(
        root, target, bound, witness, blocks, count, actual, capacity, &written);
    CHECK(status == expected);
    if (expected == VOS_TX_OK) {
        CHECK(written == length);
        memcpy(wanted, payload, length);
    } else {
        CHECK(written == SIZE_MAX);
    }
    CHECK(memcmp(actual, wanted, sizeof(actual)) == 0);
}

static void generated_paths(void)
{
    for (uint32_t depth = 0u; depth <= VOS_TX_MAX_WALK_DEPTH; ++depth) {
        for (uint32_t fan = 1u; fan <= VOS_TX_MAX_KIDS; ++fan) {
            struct vos_tx_store store;
            vos_tx_store_init(&store);
            struct vos_tx_path_witness witness = {.step_count = depth};
            struct vos_storage_base_object blocks[VOS_TX_MAX_WALK_DEPTH + 1u];
            struct vos_tx_hash target = {0};
            struct vos_tx_hash root = {0};
            for (uint32_t i = depth + 1u; i > 0u; --i) {
                struct vos_tx_object object = {
                    .payload_len = VOS_TX_MAX_PAYLOAD, .kid_count = fan
                };
                for (uint32_t j = 0u; j < object.payload_len; ++j) {
                    object.payload[j] = (uint8_t)(j + i + fan);
                }
                /* Sibling addresses have no backing objects in the store. */
                for (uint32_t j = 0u; j < fan; ++j) {
                    object.kids[j].bytes[0] = (uint8_t)(j + 1u);
                }
                if (i <= depth) {
                    object.kids[(i + depth) % fan] = root;
                    witness.steps[i - 1u] = root;
                }
                CHECK(vos_tx_store_put(&store, &object, &root) == VOS_TX_OK);
                encode(&object, &blocks[i - 1u]);
                if (i == depth + 1u) {
                    target = root;
                }
            }
            uint8_t reference[VOS_TX_MAX_PAYLOAD];
            size_t length = 0u;
            CHECK(vos_tx_path_read(&store, &root, &target, &witness, depth,
                                   reference, sizeof(reference), &length) == VOS_TX_OK);
            expect_read(&root, &target, depth, &witness, blocks, depth + 1u,
                        sizeof(reference), VOS_TX_OK, reference, length);
            for (uint32_t i = 0u; i <= depth; ++i) {
                blocks[i].bytes[blocks[i].length - 1u] ^= 1u;
                expect_read(&root, &target, depth, &witness, blocks, depth + 1u,
                            sizeof(reference), VOS_TX_ERR_HASH_MISMATCH, NULL, 0u);
                blocks[i].bytes[blocks[i].length - 1u] ^= 1u;
            }
        }
    }
}

static void malformed(void)
{
    const struct vos_tx_path_witness empty = {0};
    const struct vos_tx_object object = {0};
    struct vos_storage_base_object block = {0};
    struct vos_tx_hash root;
    encode(&object, &block);
    CHECK(vos_tx_hash_object(&object, &root) == VOS_TX_OK);
    size_t length = SIZE_MAX;
    CHECK(vos_storage_integrity_read_entry(&root, &root, 0u, &empty, &block,
                                           1u, NULL, 0u, &length) == VOS_TX_OK);
    CHECK(length == 0u);
    for (unsigned i = 0u; i < 7u; ++i) {
        encode(&object, &block);
        switch (i) {
        case 0u: block.bytes[0] ^= 1u; break;
        case 1u: put_u32(block.bytes + 8u, UINT32_MAX); break;
        case 2u: put_u32(block.bytes + 12u, UINT32_MAX); break;
        case 3u: block.length += 1u; break;
        case 4u: block.length -= 1u; break;
        case 5u:
            put_u32(block.bytes + 8u, VOS_TX_MAX_PAYLOAD + 1u);
            block.length += VOS_TX_MAX_PAYLOAD + 1u;
            break;
        default:
            put_u32(block.bytes + 12u, VOS_TX_MAX_KIDS + 1u);
            block.length += (VOS_TX_MAX_KIDS + 1u) * VOS_TX_DIGEST_BYTES;
            break;
        }
        CHECK(vos_sha256(block.bytes, block.length, root.bytes));
        expect_read(&root, &root, 0u, &empty, &block, 1u, 0u, VOS_TX_ERR_INVALID, NULL, 0u);
    }
    block.length = UINT32_MAX;
    expect_read(&root, &root, 0u, &empty, &block, 1u, 0u, VOS_TX_ERR_INVALID, NULL, 0u);
}

static void export_hex(const uint8_t *bytes, size_t length)
{
    putchar(' ');
    for (size_t i = 0u; i < length; ++i) {
        printf("%02x", (unsigned)bytes[i]);
    }
}

/* Fork the same rollbackable deletion at each boundary. Recovery reads
 * only the durable medium and the separately held extent ciphertext. */
static void deletion_cuts(uint32_t slot, uint64_t domain,
                          const struct vos_storage_typed_medium *initial,
                          struct vos_crypto_core *crypto,
                          const struct vos_storage_typed_tx_spec *insert,
                          uint8_t ciphertext[4][VOS_BASE_OBJECT_BYTES], int export_path)
{
    const uint32_t cuts[] = {
        VOS_STORAGE_CUT_AFTER_RESERVE, VOS_STORAGE_CUT_MID_PAYLOAD,
        VOS_STORAGE_CUT_BEFORE_CHECKPOINT, VOS_STORAGE_CUT_BEFORE_ACK, VOS_STORAGE_CUT_NONE
    };
    const struct vos_storage_typed_tx_spec deletion = {
        .op_kind = VOS_STORAGE_OP_DELETE, .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE,
        .key = insert->entries[3].key
    };
    static struct vos_storage_typed_medium durable;
    static struct vos_storage_typed_store writer, recovered;
    for (size_t i = 0u; i < sizeof(cuts) / sizeof(cuts[0]); ++i) {
        durable = *initial;
        CHECK(vos_storage_typed_reopen(&durable, &writer, crypto, slot, domain));
        CHECK(vos_storage_typed_reserve(&writer, domain, &deletion));
        CHECK(vos_storage_typed_stage(&writer, domain));
        const int published = cuts[i] == VOS_STORAGE_CUT_NONE;
        const int deleted = published || cuts[i] == VOS_STORAGE_CUT_BEFORE_ACK;
        uint64_t ack = 0u;
        CHECK(vos_storage_typed_publish(&writer, domain, cuts[i], &ack) == published);
        CHECK(ack == (published ? 3u : 0u));
        CHECK(vos_storage_typed_reopen(&durable, &recovered, crypto, slot, domain));
        CHECK(recovered.committed_generation == (deleted ? 3u : 2u));
        CHECK(durable.nonce_record.reserved_generation == 3u && durable.journal_reusable);
        struct vos_storage_base_object replies[4];
        for (size_t j = 0u; j < 4u; ++j) {
            const struct vos_typed_tree_entry *entry = &insert->entries[j];
            const int missing = deleted && j == 3u;
            struct vos_storage_extent extent;
            CHECK(vos_storage_typed_lookup(&recovered, domain, &entry->key, &extent) ==
                  (missing ? VOS_TREE_MISSING : VOS_TREE_FOUND));
            memset(&replies[j], 0xa5, sizeof(replies[j]));
            const struct vos_storage_base_object before = replies[j];
            const size_t n = entry->extent.byte_length;
            CHECK(vos_storage_fs_entry(&recovered, slot, domain, &entry->key, ciphertext[j],
                                       n, &replies[j]) == !missing);
            if (missing) {
                CHECK(memcmp(&before, &replies[j], sizeof(before)) == 0);
            } else {
                CHECK(replies[j].length == n);
            }
        }
        if (export_path) {
            printf("cut %u %u %u %u %u", (unsigned)slot, (unsigned)cuts[i],
                   (unsigned)ack, (unsigned)recovered.committed_generation,
                   (unsigned)durable.nonce_record.reserved_generation);
            for (size_t j = 0u; j < (deleted ? 3u : 4u); ++j) {
                export_hex(replies[j].bytes, replies[j].length);
            }
            putchar('\n');
        }
    }
}

static void typed_handoff(uint32_t slot, const char *proposal, int export_path)
{
    const struct vos_tx_object leaf = {.payload_len = 4u, .payload = {7u, 0u, 4u, 3u}};
    const struct vos_tx_object outside = {.payload_len = 1u, .payload = {42u}};
    struct vos_tx_hash target, other;
    CHECK(vos_tx_hash_object(&leaf, &target) == VOS_TX_OK);
    CHECK(vos_tx_hash_object(&outside, &other) == VOS_TX_OK);
    const struct vos_tx_object parent = {.kid_count = 1u, .kids = {target}};
    const struct vos_tx_policy policy = {
        .walk_depth = 2u, .key_count = 1u,
        .keys = {{.enrolled = 1u, .key_id = 11u, .hmac_key = {0x33u}}}
    };
    struct vos_tx_signed_root copies[VOS_TX_COPIES_PER_SLOT] = {
        {.version = 1u, .key_id = 11u, .root = other}, {.version = 2u, .key_id = 11u}
    };
    CHECK(vos_tx_hash_object(&parent, &copies[1].root) == VOS_TX_OK);
    CHECK(vos_tx_sign_root(&policy, &copies[0]) == VOS_TX_OK);
    CHECK(vos_tx_sign_root(&policy, &copies[1]) == VOS_TX_OK);
    struct vos_tx_signed_root boot;
    CHECK(vos_tx_select_root(&policy, copies, VOS_TX_COPIES_PER_SLOT, 0u, &boot) == VOS_TX_OK);
    CHECK(boot.version == 2u);

    /* The host supplies the persisted payload, one checked pair and the
     * independent identities of the relocated image and generation input. */
    struct vos_tx_object update = {.payload_len = 112u, .kid_count = 1u, .kids = {boot.root}};
    struct vos_tx_checked_generation expected = {.version = 3u, .base = boot.root};
    uint8_t snapshot[12u + 64u];
    FILE *input = fopen(proposal, "rb");
    CHECK(input != NULL);
    CHECK(fread(update.payload, 1u, update.payload_len, input) == update.payload_len);
    CHECK(fread(snapshot, 1u, sizeof(snapshot), input) == sizeof(snapshot));
    CHECK(fread(expected.image.bytes, 1u, VOS_TX_DIGEST_BYTES, input) == VOS_TX_DIGEST_BYTES);
    CHECK(fread(expected.generation.bytes, 1u, VOS_TX_DIGEST_BYTES, input) == VOS_TX_DIGEST_BYTES);
    CHECK(fgetc(input) == EOF && !ferror(input));
    CHECK(fclose(input) == 0);
    CHECK(vos_sha256(snapshot, sizeof(snapshot), expected.checked.bytes) == 1);

    static struct vos_storage_typed_medium medium;
    static struct vos_storage_typed_store store, reopened;
    struct vos_crypto_core crypto;
    const uint64_t domain = 81u + slot;
    const uint8_t key[VOS_CRYPTO_KEY_BYTES_256] = {0x42u, (uint8_t)slot};
    const struct vos_node_geometry geometry = {.fan = 3u, .block_bytes = 512u, .arena_nodes = 16u};
    const struct vos_tree_limits limits = {.depth_limit = 6u, .visit_limit = 64u};
    vos_crypto_core_init(&crypto, 16u);
    CHECK(vos_crypto_core_unlock_domain(&crypto, slot, domain, 2u, key, sizeof(key)));
    CHECK(vos_storage_typed_format(&medium, &store, &crypto, slot,
                                   domain, 2u, &geometry, &limits, 1u, 24u));
    struct vos_storage_typed_tx_spec tx = {
        .op_kind = VOS_STORAGE_OP_INSERT_BATCH,
        .commit_mode = VOS_STORAGE_COMMIT_ROLLBACKABLE, .entry_count = 4u
    };
    const struct vos_tx_object *objects[] = {&parent, &leaf, &outside, &update};
    uint8_t ciphertext[4][VOS_BASE_OBJECT_BYTES];
    for (size_t i = 0u; i < tx.entry_count; ++i) {
        struct vos_storage_base_object block;
        encode(objects[i], &block);
        tx.entries[i].key = (struct vos_storage_typed_key){
            .domain = domain, .space = 1u, .kind = 2u, .object = i + 1u, .version = 1u
        };
        CHECK(vos_storage_typed_seal_extent(&store, 4096u + i * 1024u, i, 1u,
                                            VOS_NODE_LEAF, block.bytes, block.length,
                                            ciphertext[i], &tx.entries[i].extent));
    }
    uint64_t ack = 0u;
    CHECK(vos_storage_typed_reserve(&store, domain, &tx));
    CHECK(vos_storage_typed_stage(&store, domain));
    CHECK(vos_storage_typed_publish(&store, domain, VOS_STORAGE_CUT_NONE, &ack));
    CHECK(ack == 2u);
    CHECK(vos_storage_typed_reopen(&medium, &reopened, &crypto, slot, domain));
    struct vos_storage_base_object replies[4];
    for (size_t i = 0u; i < tx.entry_count; ++i) {
        const size_t n = tx.entries[i].extent.byte_length;
        memset(&replies[i], 0x5a, sizeof(replies[i]));
        const struct vos_storage_base_object before = replies[i];
        ciphertext[i][0] ^= 1u;
        CHECK(!vos_storage_fs_entry(&reopened, slot, domain, &tx.entries[i].key,
                                    ciphertext[i], n, &replies[i]));
        ciphertext[i][0] ^= 1u;
        CHECK(!vos_storage_fs_entry(&reopened, slot, domain + 1u, &tx.entries[i].key,
                                    ciphertext[i], n, &replies[i]));
        CHECK(!vos_storage_fs_entry(&reopened, slot ^ 1u, domain, &tx.entries[i].key,
                                    ciphertext[i], n, &replies[i]));
        CHECK(memcmp(&before, &replies[i], sizeof(before)) == 0);
        CHECK(vos_storage_fs_entry(&reopened, slot, domain, &tx.entries[i].key,
                                   ciphertext[i], n, &replies[i]));
        CHECK(replies[i].length == n);
        for (size_t j = n; j < sizeof(replies[i].bytes); ++j) {
            CHECK(replies[i].bytes[j] == 0u);
        }
    }
    const struct vos_tx_path_witness witness = {.step_count = 1u, .steps = {target}};
    expect_read(&boot.root, &target, 1u, &witness, replies, 2u, 4u,
                VOS_TX_OK, leaf.payload, leaf.payload_len);
    expect_read(&boot.root, &target, 1u, &witness, replies, 2u, 3u,
                VOS_TX_ERR_BUFFER, NULL, 0u);
    expect_read(&boot.root, &other, 1u, &witness, replies, 2u, 4u,
                VOS_TX_ERR_TARGET_MISMATCH, NULL, 0u);
    expect_read(&boot.root, &target, 0u, &witness, replies, 2u, 4u,
                VOS_TX_ERR_DEPTH, NULL, 0u);
    expect_read(&boot.root, &target, 1u, &witness, replies, 1u, 4u,
                VOS_TX_ERR_MISSING, NULL, 0u);
    expect_read(&boot.root, &target, 1u, &witness, replies, 3u, 4u,
                VOS_TX_ERR_MISSING, NULL, 0u);
    expect_read(&other, &target, 1u, &witness, replies, 2u, 4u,
                VOS_TX_ERR_HASH_MISMATCH, NULL, 0u);
    /* Bind the reopened extents to a fresh checked generation. */
    struct vos_tx_store dag;
    vos_tx_store_init(&dag);
    struct vos_tx_hash addr;
    CHECK(vos_tx_store_put(&dag, &leaf, &addr) == VOS_TX_OK);
    CHECK(vos_tx_store_put(&dag, &parent, &addr) == VOS_TX_OK);
    struct vos_tx_signed_root next = {.version = 3u, .key_id = 11u};
    CHECK(vos_tx_store_put(&dag, &update, &next.root) == VOS_TX_OK);
    CHECK(vos_tx_sign_root(&policy, &next) == VOS_TX_OK);
    struct vos_tx_ab ab;
    vos_tx_ab_init(&ab, &boot, &copies[0], 2u, NULL);
    const struct vos_tx_witness_evidence evidence = {
        .checkpoint_accepted = 1u, .checkpoint_consistent = 1u, .base_included = 1u,
        .proof_admitted = 1u, .verdict_root = next.root, .offered_checkpoint = next.root
    };
    CHECK(vos_tx_stage(&ab, &next) == VOS_TX_OK);
    CHECK(vos_transactor_commit_entry(&policy, &dag, &ab, 2u, &evidence, &expected,
                                      snapshot, sizeof(snapshot)) == VOS_TX_OK);
    struct vos_tx_hash checked;
    CHECK(vos_tx_restore_checked(&policy, &dag, &ab, 2u, &next, snapshot,
                                 sizeof(snapshot), &checked) == VOS_TX_OK);
    CHECK(memcmp(checked.bytes, expected.checked.bytes, VOS_TX_DIGEST_BYTES) == 0);
    const struct vos_tx_path_witness via_base = {.step_count = 2u, .steps = {boot.root, target}};
    struct vos_storage_base_object path[] = {replies[3], replies[0], replies[1]};
    const struct vos_tx_signed_root *live = vos_tx_ab_live(&ab);
    expect_read(&live->root, &target, 2u, &via_base, path, 3u, 4u,
                VOS_TX_OK, leaf.payload, leaf.payload_len);
    const struct vos_tx_hash committed = live->root;
    path[0].bytes[VOS_BASE_HEADER_BYTES + 80u] ^= 1u;
    expect_read(&live->root, &target, 2u, &via_base, path, 3u, 4u,
                VOS_TX_ERR_HASH_MISMATCH, NULL, 0u);
    CHECK(vos_tx_health_check(&policy, &dag, &ab, 2u, 0u, 1u) == VOS_TX_OK);
    CHECK(vos_tx_restore_checked(&policy, &dag, &ab, 2u, &next, snapshot,
                                 sizeof(snapshot), &checked) == VOS_TX_ERR_UNVERIFIED);
    expect_read(&vos_tx_ab_live(&ab)->root, &target, 1u, &witness, replies, 2u, 4u,
                VOS_TX_OK, leaf.payload, leaf.payload_len);
    if (export_path) {
        printf("%u", (unsigned)slot);
        export_hex(committed.bytes, VOS_TX_DIGEST_BYTES);
        export_hex(vos_tx_ab_live(&ab)->root.bytes, VOS_TX_DIGEST_BYTES);
        export_hex(target.bytes, VOS_TX_DIGEST_BYTES);
        for (uint32_t i = 0u; i < tx.entry_count; ++i) {
            export_hex(replies[i].bytes, replies[i].length);
        }
        putchar('\n');
    }

    deletion_cuts(slot, domain, &medium, &crypto, &tx, ciphertext, export_path);

    /* A valid extent with a valid older signature still lacks a link. */
    replies[1] = replies[2];
    const struct vos_tx_path_witness unlinked = {.step_count = 1u, .steps = {other}};
    expect_read(&boot.root, &other, 1u, &unlinked, replies, 2u, 4u,
                VOS_TX_ERR_BAD_LINK, NULL, 0u);
    memcpy(replies[0].bytes + 16u, other.bytes, sizeof(other.bytes));
    expect_read(&boot.root, &other, 1u, &unlinked, replies, 2u, 4u,
                VOS_TX_ERR_HASH_MISMATCH, NULL, 0u);
}

int main(int argc, char **argv)
{
    const int export_path = argc == 3 && strcmp(argv[2], "--export-path") == 0;
    CHECK(argc == 2 || export_path);
    typed_handoff(VOS_CRYPTO_DOMAIN_SYSTEM, argv[1], export_path);
    typed_handoff(VOS_CRYPTO_DOMAIN_USER, argv[1], export_path);
    malformed();
    generated_paths();
    puts("storage integrity: ok");
    return EXIT_SUCCESS;
}
