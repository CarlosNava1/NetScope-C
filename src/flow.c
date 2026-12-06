
#include "flow.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stddef.h>

#define FNV_OFFSET_BASIS 2166136261u
#define FNV_PRIME 16777619u

#define NO_SLOT FLOW_TABLE_SIZE

/* Return monotonic time in milliseconds */
static uint64_t get_monotonic_time_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }

    return (uint64_t)ts.tv_sec * 1000ULL +
           (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* Hash one byte using FNV-1a */
static uint32_t hash_byte(uint32_t hash, uint8_t byte)
{
    hash ^= byte;
    hash *= FNV_PRIME;

    return hash;
}

static uint32_t hash_u16(uint32_t hash, uint16_t value)
{
    hash = hash_byte(hash, (uint8_t)(value & 0xFF));
    hash = hash_byte(hash, (uint8_t)(value >> 8));

    return hash;
}

static uint32_t hash_u32(uint32_t hash, uint32_t value)
{
    hash = hash_byte(hash, (uint8_t)(value & 0xFF));
    hash = hash_byte(hash, (uint8_t)((value >> 8) & 0xFF));
    hash = hash_byte(hash, (uint8_t)((value >> 16) & 0xFF));
    hash = hash_byte(hash, (uint8_t)((value >> 24) & 0xFF));

    return hash;
}

/* Compare two network endpoints */
static bool endpoint_less(
    uint32_t ip_a,
    uint16_t port_a,
    uint32_t ip_b,
    uint16_t port_b
)
{
    if (ip_a != ip_b) {
        return ip_a < ip_b;
    }

    return port_a < port_b;
}

/* Generate a canonical bidirectional hash */
static size_t flow_hash(const flow_key_t *key)
{
    uint32_t hash = FNV_OFFSET_BASIS;

    bool source_first = endpoint_less(
        key->src_ip,
        key->src_port,
        key->dst_ip,
        key->dst_port
    );

    uint32_t first_ip = source_first ? key->src_ip : key->dst_ip;
    uint16_t first_port = source_first ? key->src_port : key->dst_port;

    uint32_t second_ip = source_first ? key->dst_ip : key->src_ip;
    uint16_t second_port = source_first ? key->dst_port : key->src_port;

    hash = hash_u32(hash, first_ip);
    hash = hash_u16(hash, first_port);

    hash = hash_u32(hash, second_ip);
    hash = hash_u16(hash, second_port);

    hash = hash_byte(hash, key->protocol);

    return (size_t)(hash % FLOW_TABLE_SIZE);
}

/* Check whether two flow keys are identical */
static bool flow_key_equal(
    const flow_key_t *a,
    const flow_key_t *b
)
{
    return a->src_ip == b->src_ip &&
           a->dst_ip == b->dst_ip &&
           a->src_port == b->src_port &&
           a->dst_port == b->dst_port &&
           a->protocol == b->protocol;
}

/* Check whether two keys represent opposite directions */
static bool flow_key_reverse_equal(
    const flow_key_t *a,
    const flow_key_t *b
)
{
    return a->src_ip == b->dst_ip &&
           a->dst_ip == b->src_ip &&
           a->src_port == b->dst_port &&
           a->dst_port == b->src_port &&
           a->protocol == b->protocol;
}

/* Extract flow key from packet */
static flow_key_t flow_key_from_packet(const packet_info_t *packet)
{
    flow_key_t key = {0};

    key.src_ip = packet->src_ip;
    key.dst_ip = packet->dst_ip;
    key.src_port = packet->src_port;
    key.dst_port = packet->dst_port;
    key.protocol = packet->ip_protocol;

    return key;
}

/* Initialize flow table */
void flow_table_init(flow_table_t *table)
{
    if (table == NULL) {
        return;
    }

    memset(table, 0, sizeof(*table));

    table->last_cleanup_ms = get_monotonic_time_ms();
}

/* Remove flows that have been idle for too long */
void flow_table_expire(
    flow_table_t *table,
    uint32_t timeout_seconds
)
{
    if (table == NULL) {
        return;
    }

    uint64_t now = get_monotonic_time_ms();
    uint64_t timeout_ms = (uint64_t)timeout_seconds * 1000ULL;

    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        flow_entry_t *entry = &table->entries[i];

        if (!entry->active) {
            continue;
        }

        if (now >= entry->last_seen_ms &&
            now - entry->last_seen_ms >= timeout_ms) {

            entry->active = false;
            entry->deleted = true;

            if (table->total_flows > 0) {
                table->total_flows--;
            }
        }
    }

    table->last_cleanup_ms = now;
}

/* Update hash-based bidirectional flow table */
void flow_table_update(
    flow_table_t *table,
    const packet_info_t *packet,
    uint32_t packet_size
)
{
    if (table == NULL || packet == NULL) {
        return;
    }

    /* Only track TCP and UDP */
    if (packet->transport != TRANSPORT_TCP &&
        packet->transport != TRANSPORT_UDP) {
        return;
    }

    uint64_t now = get_monotonic_time_ms();

    /* Periodic expiration */
    if (now >= table->last_cleanup_ms &&
        now - table->last_cleanup_ms >= FLOW_CLEANUP_INTERVAL_MS) {

        flow_table_expire(
            table,
            FLOW_IDLE_TIMEOUT_SECONDS
        );

        now = get_monotonic_time_ms();
    }

    flow_key_t key = flow_key_from_packet(packet);
    size_t index = flow_hash(&key);

    size_t first_deleted = NO_SLOT;

    /*
     * Linear probing with tombstones.
     * Never stop at a deleted slot: a matching entry
     * may exist further along the probe sequence.
     */
    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        flow_entry_t *entry = &table->entries[index];

        if (entry->active) {
            if (flow_key_equal(&entry->key, &key) ||
                flow_key_reverse_equal(&entry->key, &key)) {

                entry->packets++;
                entry->bytes += packet_size;
                entry->last_seen_ms = now;

                return;
            }
        } else if (entry->deleted) {
            if (first_deleted == NO_SLOT) {
                first_deleted = index;
            }
        } else {
            /* Truly empty slot: insertion can stop here */
            size_t insert_index =
                first_deleted != NO_SLOT ? first_deleted : index;

            flow_entry_t *new_entry =
                &table->entries[insert_index];

            new_entry->key = key;
            new_entry->packets = 1;
            new_entry->bytes = packet_size;
            new_entry->first_seen_ms = now;
            new_entry->last_seen_ms = now;
            new_entry->active = true;
            new_entry->deleted = false;

            table->total_flows++;

            return;
        }

        index = (index + 1) % FLOW_TABLE_SIZE;
    }

    /* Table has no empty slots; reuse a tombstone if available */
    if (first_deleted != NO_SLOT) {
        flow_entry_t *new_entry =
            &table->entries[first_deleted];

        new_entry->key = key;
        new_entry->packets = 1;
        new_entry->bytes = packet_size;
        new_entry->first_seen_ms = now;
        new_entry->last_seen_ms = now;
        new_entry->active = true;
        new_entry->deleted = false;

        table->total_flows++;
    }
}

/* Print flow table */
void flow_table_print(const flow_table_t *table)
{
    if (table == NULL) {
        return;
    }

    printf("\n");
    printf("====================================\n");
    printf("      NetScope-C Flow Tracking      \n");
    printf("====================================\n");

    printf("Active bidirectional flows: %llu\n",
           (unsigned long long)table->total_flows);

    printf("------------------------------------\n");

    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        const flow_entry_t *entry = &table->entries[i];

        if (!entry->active) {
            continue;
        }

        printf(
            "Flow %llu | Protocol: %s | "
            "Packets: %llu | Bytes: %llu\n",
            (unsigned long long)i + 1,
            entry->key.protocol == 6 ? "TCP" : "UDP",
            (unsigned long long)entry->packets,
            (unsigned long long)entry->bytes
        );

        printf(
            "  %u.%u.%u.%u:%u <-> %u.%u.%u.%u:%u\n",
            (entry->key.src_ip >> 24) & 0xFF,
            (entry->key.src_ip >> 16) & 0xFF,
            (entry->key.src_ip >> 8) & 0xFF,
            entry->key.src_ip & 0xFF,
            (unsigned int)entry->key.src_port,
            (entry->key.dst_ip >> 24) & 0xFF,
            (entry->key.dst_ip >> 16) & 0xFF,
            (entry->key.dst_ip >> 8) & 0xFF,
            entry->key.dst_ip & 0xFF,
            (unsigned int)entry->key.dst_port
        );
    }

    printf("====================================\n");
}
