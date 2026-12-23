// SPDX-License-Identifier: Apache-2.0
/* Compile the real owner with fixed, noncryptographic verification oracles.
 * The recovered typed device campaign independently checks the storage calls. */
#include "../src/resident_reads.c"

static int fixture_matches(vos_resident_verification receipt,
                           const struct vos_resident_identity *identity,
                           const uint8_t *bytes, size_t length)
{
    if (receipt == NULL || receipt->length != length ||
        receipt->identity.domain != identity->domain ||
        identity->version != 1u || identity->root[0] != 0x6au) return 0;
    for (size_t i = 0u; i < length; ++i)
        if (bytes[i] != (uint8_t)(7u + 3u * i)) return 0;
    return 1;
}

/* At each boundary the caller supplies integer address observations in
 * the scalar ABI argument registers. The trace reader checks every store
 * in the interval against these disjoint regions. */
static int read_window(unsigned long base, unsigned long common_end, unsigned long end,
                       unsigned long output, size_t output_size, uint32_t opening)
{
    return base < common_end && common_end < end &&
           (output >= end || output + output_size <= base) && opening <= 1u;
}

int vos_storage_typed_verify_resident_pio(
    vos_resident_verification receipt, const struct vos_resident_identity *identity,
    const uint8_t *bytes, size_t length)
{
    return fixture_matches(receipt, identity, bytes, length) && identity->generation == 1u;
}

int vos_storage_typed_verify_retained_pio(
    vos_resident_verification receipt, const struct vos_resident_identity *identity,
    const uint8_t *bytes, size_t length)
{
    return fixture_matches(receipt, identity, bytes, length) && receipt->pinned == 1u;
}

static int exercise(uint32_t kind)
{
    struct vos_resident_owner owner;
    struct vos_resident_handle handles[VOS_RESIDENT_HOLDERS];
    struct vos_storage_typed_resident_receipt receipt;
    struct vos_resident_identity id = {
        .owner = 7u, .domain = kind, .object = 19u, .version = 1u,
        .generation = 1u, .kind = kind, .root = {0x6au}
    };
    receipt.identity.domain = kind;
    receipt.length = VOS_RESIDENT_BYTES;
    receipt.pinned = 0u;
    uint8_t source[VOS_RESIDENT_BYTES];
    uint8_t output[VOS_RESIDENT_BYTES];
    for (size_t i = 0u; i < VOS_RESIDENT_BYTES; ++i) source[i] = (uint8_t)(7u + 3u * i);
    if (!vos_resident_init(&owner, 1u, 1u, 99u)) return 1;
    if (!vos_resident_publish(&owner, &id, source, sizeof(source))) return 2;
    source[0] ^= 1u;
    for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h)
        if (!vos_resident_admit(&owner, h, kind, &id, h, receipt.length - h,
                                1u, 10u, &handles[h])) return 3;
    const unsigned long base = cgetaddr(&owner);
    const unsigned long boundary = cgetaddr(owner.pending);
    const unsigned long end = base + sizeof(owner);
    if (!read_window(base, boundary, end, cgetaddr(output), sizeof(output), 1u)) return 14;
    uint64_t seq[VOS_RESIDENT_HOLDERS];
    for (uint32_t round = 0u; round < 2u; ++round) {
        for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
            const size_t n = round == 0u ? handles[h].length : h;
            if (!vos_resident_begin(&owner, &handles[h], kind, 0u, n, 2u, &seq[h]) ||
                seq[h] != round + 1u) return 4;
        }
        for (uint32_t h = 0u; h < VOS_RESIDENT_HOLDERS; ++h) {
            const size_t n = round == 0u ? handles[h].length : h;
            size_t length = 999u;
            output[0] = 0xa5u;
            if (vos_resident_complete(&owner, &handles[h], kind, seq[h], 3u,
                                      VOS_RESIDENT_RETAINED, &receipt, output,
                                      sizeof(output), &length)) return 5;
            receipt.length = VOS_RESIDENT_BYTES - 1u;
            if (vos_resident_complete(&owner, &handles[h], kind, seq[h], 3u,
                                      VOS_RESIDENT_EXACT, &receipt, output,
                                      sizeof(output), &length)) return 6;
            receipt.length = VOS_RESIDENT_BYTES;
            if (length != 999u || output[0] != 0xa5u || !owner.pending[h].active) return 7;
            if (!vos_resident_complete(&owner, &handles[h], kind, seq[h], 3u,
                                       VOS_RESIDENT_EXACT, &receipt, output,
                                       sizeof(output), &length)) return 8;
            if (length != n || owner.pending[h].active) return 9;
            for (size_t i = 0u; i < n; ++i)
                if (output[i] != (uint8_t)(7u + 3u * (i + h))) return 10;
        }
    }
    if (!read_window(base, boundary, end, cgetaddr(output), sizeof(output), 0u)) return 15;
    if (vos_resident_retire(&owner, 0) || !owner.common.backing[0].occupied ||
        owner.common.backing[0].bytes[0] != 7u) return 11;
    if (!vos_resident_retire(&owner, 1) || owner.common.backing[0].occupied) return 12;
    for (size_t i = 0u; i < VOS_RESIDENT_BYTES; ++i)
        if (owner.common.backing[0].bytes[i] != 0u) return 13;
    return 0;
}

int main(void)
{
    const int first = exercise(VOS_RESIDENT_SYSTEM);
    if (first != 0) return first;
    const int second = exercise(VOS_RESIDENT_USER);
    return second == 0 ? 0 : 32 + second;
}
