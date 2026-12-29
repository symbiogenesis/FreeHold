// SPDX-License-Identifier: Apache-2.0
/* Serialized [target observer](../README.md#client-observation-across-target-recovery).
 * The kernel passes the fenced indices while the service is stopped. */
#define VOS_COPY_TARGET
#include "vos_copy_service.h"
#include "../../copy-service/src/copy_client.c"

struct client_state {
    uint32_t acquired, interrupted, delayed, delivered;
    struct vos_copy_client client;
    struct vos_copy_key old, fresh;
    uint8_t old_byte;
    uint32_t stale, duplicate, repeated_retirement;
};

/* The grant covers only the prefix of the first slot up to the first word
 * of data. Its access never reaches a second slot or the service stack. */
_Static_assert(sizeof(struct client_state) <= 128, "client state grant");
_Static_assert(offsetof(struct client_state, old) == 48, "saved request");
_Static_assert(offsetof(struct client_state, fresh) == 60, "fresh request");
_Static_assert(offsetof(struct client_state, old_byte) == 72, "delayed payload");
_Static_assert(offsetof(struct client_state, stale) == 76, "refusal results");
_Static_assert(offsetof(vos_copy_payload, bytes) == 24, "public slot prefix");
_Static_assert(offsetof(vos_copy_ring, slots) == 16, "first ring slot");

int vos_client_visit(struct client_state *state, uint8_t *destination,
                     const uint8_t *reply, const vos_copy_payload *slot,
                     uint32_t generation, uint32_t produced,
                     uint32_t consumed, uint32_t armed)
{
    if (armed || *destination != 0)
        return 0;
    struct vos_copy_client *const client = &state->client;
    if (state->acquired && !state->interrupted) {
        if (generation != 2 || produced || consumed)
            return 0;
        state->interrupted = vos_copy_client_retire(client, 11, generation);
        state->repeated_retirement = vos_copy_client_retire(client, 11, generation);
        if (state->interrupted != VOS_COPY_PEER_RESTARTED ||
            state->repeated_retirement != VOS_COPY_RETIRE_REFUSED ||
            !vos_copy_client_reopen(client, 11, generation, produced, consumed, armed))
            return 0;
        return 2;
    }
    if (produced != 1 || slot->life.request != 7 || slot->length != 1 ||
        slot->life.readers || !slot->life.validated)
        return 0;
    if (consumed == 0 && slot->life.state == VOS_COPY_SUBMITTED) {
        if (!state->acquired) {
            if (generation != 1)
                return 0;
            client->session = 11;
            client->generation = generation;
            state->old.session = 11;
            state->old.generation = generation;
            state->old.request = slot->life.request;
            state->old_byte = slot->bytes[0];
            state->acquired = vos_copy_client_publish(client, &state->old, 0, slot->length);
            return state->acquired && state->old_byte == 123 ? 1 : 0;
        }
        if (generation != 2 || slot->bytes[0] != 124 ||
            vos_copy_client_publish(client, &state->old, 0, slot->length))
            return 0;
        state->fresh.session = 11;
        state->fresh.generation = generation;
        state->fresh.request = slot->life.request;
        if (!vos_copy_client_publish(client, &state->fresh, 0, slot->length))
            return 0;
        state->stale = vos_copy_client_publish(client, &state->old, 0, slot->length);
        state->delayed = vos_copy_client_deliver(client, &state->old, &state->old_byte,
                                                 1, destination, 1);
        return !state->stale && !state->delayed && !*destination ? 3 : 0;
    }
    if (generation != 2 || consumed != 1 || slot->life.state != VOS_COPY_RECLAIMED ||
        state->fresh.request != slot->life.request || state->delivered)
        return 0;
    state->delivered = vos_copy_client_deliver(client, &state->fresh, reply,
                                               slot->length, destination, 1);
    state->duplicate = vos_copy_client_deliver(client, &state->fresh, reply,
                                               slot->length, destination, 1);
    if (!state->delivered || state->duplicate || *destination != 124)
        return 0;
    return 4;
}
