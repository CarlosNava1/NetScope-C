
#ifndef NETSCOPE_FLOW_H
#define NETSCOPE_FLOW_H

#include <stdbool.h>
#include <stdint.h>

#include "packet.h"

#define FLOW_TABLE_SIZE 4096
#define FLOW_IDLE_TIMEOUT_SECONDS 60
#define FLOW_CLEANUP_INTERVAL_MS 1000

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;

    uint16_t src_port;
    uint16_t dst_port;

    uint8_t protocol;
} flow_key_t;

typedef struct {
    flow_key_t key;

    uint64_t packets;
    uint64_t bytes;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;

    bool active;
    bool deleted;
} flow_entry_t;

typedef struct {
    flow_entry_t entries[FLOW_TABLE_SIZE];

    uint64_t total_flows;
    uint64_t last_cleanup_ms;
} flow_table_t;

void flow_table_init(flow_table_t *table);

void flow_table_update(
    flow_table_t *table,
    const packet_info_t *packet,
    uint32_t packet_size
);

void flow_table_expire(
    flow_table_t *table,
    uint32_t timeout_seconds
);

void flow_table_print(const flow_table_t *table);

#endif
