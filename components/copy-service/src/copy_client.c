// SPDX-License-Identifier: Apache-2.0
#include "vos_copy_client.h"
#include "copy_service_config.h"

static int current(const struct vos_copy_client *client, const struct vos_copy_key *key)
{
    return client != 0 && key != 0 && client->generation != 0 &&
           key->session == client->session && key->generation == client->generation;
}

int vos_copy_client_publish(struct vos_copy_client *client,
                            const struct vos_copy_key *key, uint32_t operation,
                            size_t length)
{
    if (!current(client, key) || client->phase != VOS_COPY_READY ||
        operation >= VOS_COPY_OPERATION_COUNT || length > vos_copy_payload_limit(operation))
        return 0;
    client->request = key->request;
    client->length = length;
    client->phase = VOS_COPY_LIVE;
    return 1;
}

int vos_copy_client_deliver(struct vos_copy_client *client,
                            const struct vos_copy_key *key,
                            const uint8_t *bytes, size_t length,
                            uint8_t *destination, size_t capacity)
{
    if (!current(client, key) || client->phase != VOS_COPY_LIVE ||
        key->request != client->request || length != client->length ||
        length > VOS_COPY_MAX_PAYLOAD || length > capacity ||
        (length != 0 && (bytes == 0 || destination == 0)))
        return 0;
    for (size_t i = 0; i < length; ++i)
        destination[i] = bytes[i];
    client->phase = VOS_COPY_DELIVERED;
    return 1;
}

enum vos_copy_retirement vos_copy_client_retire(struct vos_copy_client *client,
                                                uint32_t session, uint64_t next)
{
    if (client == 0 || session != client->session || client->generation == 0 ||
        next > UINT32_MAX || next != (uint64_t)client->generation + 1 ||
        (client->phase != VOS_COPY_READY && client->phase != VOS_COPY_LIVE &&
         client->phase != VOS_COPY_DELIVERED))
        return VOS_COPY_RETIRE_REFUSED;
    const enum vos_copy_retirement result = client->phase == VOS_COPY_LIVE ?
        VOS_COPY_PEER_RESTARTED : VOS_COPY_NO_RESULT;
    client->generation = (uint32_t)next;
    client->request = 0;
    client->length = 0;
    client->phase = VOS_COPY_RETIRED;
    return result;
}

int vos_copy_client_reopen(struct vos_copy_client *client,
                           uint32_t session, uint32_t generation,
                           uint32_t produced, uint32_t consumed, uint32_t armed)
{
    if (client == 0 || client->phase != VOS_COPY_RETIRED ||
        client->session != session || !generation || client->generation != generation ||
        produced || consumed || armed)
        return 0;
    client->phase = VOS_COPY_READY;
    return 1;
}
