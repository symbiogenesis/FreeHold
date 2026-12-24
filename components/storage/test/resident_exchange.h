// SPDX-License-Identifier: Apache-2.0
#ifndef VOS_RESIDENT_EXCHANGE_H
#define VOS_RESIDENT_EXCHANGE_H

/* Native typed device exchange. Each row carries a payload, its complete
 * VOSTRES2 digest input, the admitted root and the authenticated block
 * inputs. The four rows are system old/new, then user old/new. */
enum {
    ROW_BYTES = 384u, PAYLOAD_BYTES = 39u, RECORD = 64u, RECORD_BYTES = 164u,
    TYPED_KEY = RECORD + 52u, CHECKPOINT = TYPED_KEY + 48u,
    DIGEST = CHECKPOINT + 32u, ROOT = DIGEST + 32u, TAG = ROOT + 32u,
    CIPHER = TAG + 16u, NONCE = CIPHER + PAYLOAD_BYTES, AAD = NONCE + 12u
};

_Static_assert(AAD + 56u <= ROW_BYTES, "exchange row extent");

static uint64_t row_domain(const uint8_t *row)
{
    uint64_t domain = 0u;
    for (size_t i = 0u; i < 8u; ++i) domain = (domain << 8u) | row[TYPED_KEY + i];
    return domain;
}

#endif
