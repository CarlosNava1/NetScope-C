#include "flow.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define FNV_OFFSET_BASIS 2166136261u
#define FNV_PRIME 16777619u

/* Find an active flow matching a specific key */
static const flow_entry_t *find_flow(
    const flow_table_t *table,
    const packet_info_t *packet
)
{
    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        const flow_entry_t *entry = &table->entries[i];

        if (!entry->active) {
            continue;
        }

        bool direct =
            entry->key.src_ip == packet->src_ip &&
            entry->key.dst_ip == packet->dst_ip &&
            entry->key.src_port == packet->src_port &&
            entry->key.dst_port == packet->dst_port;

        bool reverse =
            entry->key.src_ip == packet->dst_ip &&
            entry->key.dst_ip == packet->src_ip &&
            entry->key.src_port == packet->dst_port &&
            entry->key.dst_port == packet->src_port;

        if ((direct || reverse) &&
            entry->key.protocol == packet->ip_protocol) {
            return entry;
        }
    }

    return NULL;
}

/* Create a UDP packet */
static packet_info_t create_udp_packet(
    uint32_t src_ip,
    uint32_t dst_ip,
    uint16_t src_port,
    uint16_t dst_port
)
{
    packet_info_t packet;
    memset(&packet, 0, sizeof(packet));

    packet.ether_type = 0x0800;
    packet.src_ip = src_ip;
    packet.dst_ip = dst_ip;
    packet.src_port = src_port;
    packet.dst_port = dst_port;
    packet.ip_protocol = 17;
    packet.transport = TRANSPORT_UDP;

    return packet;
}

/* Hash helpers used to generate deliberate collisions */
static uint32_t test_hash_byte(uint32_t hash, uint8_t byte)
{
    hash ^= byte;
    hash *= FNV_PRIME;

    return hash;
}

static uint32_t test_hash_u16(uint32_t hash, uint16_t value)
{
    hash = test_hash_byte(hash, (uint8_t)(value & 0xFF));
    hash = test_hash_byte(hash, (uint8_t)(value >> 8));

    return hash;
}

static uint32_t test_hash_u32(uint32_t hash, uint32_t value)
{
    hash = test_hash_byte(hash, (uint8_t)(value & 0xFF));
    hash = test_hash_byte(hash, (uint8_t)((value >> 8) & 0xFF));
    hash = test_hash_byte(hash, (uint8_t)((value >> 16) & 0xFF));
    hash = test_hash_byte(hash, (uint8_t)((value >> 24) & 0xFF));

    return hash;
}

/* Reproduce the production flow hash */
static size_t test_flow_hash(const packet_info_t *packet)
{
    uint32_t hash = FNV_OFFSET_BASIS;

    bool source_first = false;

    if (packet->src_ip != packet->dst_ip) {
        source_first = packet->src_ip < packet->dst_ip;
    } else {
        source_first = packet->src_port < packet->dst_port;
    }

    uint32_t first_ip =
        source_first ? packet->src_ip : packet->dst_ip;

    uint16_t first_port =
        source_first ? packet->src_port : packet->dst_port;

    uint32_t second_ip =
        source_first ? packet->dst_ip : packet->src_ip;

    uint16_t second_port =
        source_first ? packet->dst_port : packet->src_port;

    hash = test_hash_u32(hash, first_ip);
    hash = test_hash_u16(hash, first_port);

    hash = test_hash_u32(hash, second_ip);
    hash = test_hash_u16(hash, second_port);

    hash = test_hash_byte(hash, packet->ip_protocol);

    return (size_t)(hash % FLOW_TABLE_SIZE);
}

/* Generate a different flow with the same initial hash */
static packet_info_t create_colliding_packet(
    const packet_info_t *base,
    uint16_t avoid_port_1,
    uint16_t avoid_port_2
)
{
    for (uint32_t port = 1; port <= UINT16_MAX; port++) {

        if (port == avoid_port_1 || port == avoid_port_2) {
            continue;
        }

        packet_info_t candidate = *base;
        candidate.src_port = (uint16_t)port;

        if (test_flow_hash(&candidate) == test_flow_hash(base)) {
            return candidate;
        }
    }

    assert(0 && "Could not generate a hash collision");

    return *base;
}

/* Test 1: Initialization */
static void test_flow_table_initialization(void)
{
    flow_table_t table;

    flow_table_init(&table);

    assert(table.total_flows == 0);

    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        assert(!table.entries[i].active);
        assert(!table.entries[i].deleted);
    }

    printf("[PASS] Flow table initialization\n");
}

/* Test 2: New UDP flow */
static void test_new_udp_flow(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t packet = create_udp_packet(
        0xC0A8010A,
        0xC0A80101,
        50000,
        123
    );

    flow_table_update(&table, &packet, 90);

    const flow_entry_t *entry = find_flow(&table, &packet);

    assert(table.total_flows == 1);
    assert(entry != NULL);
    assert(entry->packets == 1);
    assert(entry->bytes == 90);
    assert(entry->last_seen_ms > 0);

    printf("[PASS] New UDP flow creation\n");
}

/* Test 3: Bidirectional aggregation */
static void test_bidirectional_flow(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t outgoing = create_udp_packet(
        0xC0A8010A,
        0xC0A80101,
        50000,
        123
    );

    packet_info_t incoming = create_udp_packet(
        0xC0A80101,
        0xC0A8010A,
        123,
        50000
    );

    flow_table_update(&table, &outgoing, 90);
    flow_table_update(&table, &incoming, 90);

    const flow_entry_t *entry = find_flow(&table, &outgoing);

    assert(table.total_flows == 1);
    assert(entry != NULL);
    assert(entry->packets == 2);
    assert(entry->bytes == 180);

    printf("[PASS] Bidirectional flow aggregation\n");
}

/* Test 4: Different ports create separate flows */
static void test_different_ports_create_separate_flows(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t first = create_udp_packet(
        0xC0A8010A,
        0xC0A80101,
        50000,
        123
    );

    packet_info_t second = create_udp_packet(
        0xC0A8010A,
        0xC0A80101,
        50001,
        123
    );

    flow_table_update(&table, &first, 90);
    flow_table_update(&table, &second, 90);

    assert(table.total_flows == 2);

    printf("[PASS] Different ports create separate flows\n");
}

/* Test 5: ICMP packets must not create flows */
static void test_icmp_is_ignored(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t packet;
    memset(&packet, 0, sizeof(packet));

    packet.ether_type = 0x0800;
    packet.ip_protocol = 1;
    packet.transport = TRANSPORT_NONE;

    flow_table_update(&table, &packet, 98);

    assert(table.total_flows == 0);

    printf("[PASS] ICMP packets are ignored\n");
}

/* Test 6: Expired flows are removed */
static void test_flow_expiration(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t packet = create_udp_packet(
        0x0A000001,
        0x0A000002,
        50000,
        123
    );

    flow_table_update(&table, &packet, 90);

    assert(table.total_flows == 1);

    const flow_entry_t *entry = find_flow(&table, &packet);
    assert(entry != NULL);

    /* Simulate an old flow without waiting */
    flow_entry_t *mutable_entry = (flow_entry_t *)entry;

    mutable_entry->last_seen_ms = 0;

    flow_table_expire(&table, 1);

    assert(table.total_flows == 0);
    assert(!mutable_entry->active);
    assert(mutable_entry->deleted);

    printf("[PASS] Expired flows are removed\n");
}

/* Test 7: Tombstones preserve collision lookup */
static void test_tombstone_preserves_collision_lookup(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t first = create_udp_packet(
        0x0A000001,
        0x0A000002,
        50000,
        123
    );

    packet_info_t second = create_colliding_packet(
        &first,
        first.src_port,
        0
    );

    assert(test_flow_hash(&first) == test_flow_hash(&second));

    flow_table_update(&table, &first, 100);
    flow_table_update(&table, &second, 200);

    assert(table.total_flows == 2);

    size_t first_slot = test_flow_hash(&first);
    size_t second_slot = (first_slot + 1) % FLOW_TABLE_SIZE;

    assert(table.entries[first_slot].active);
    assert(table.entries[second_slot].active);

    /* Expire only the first flow */
    table.entries[first_slot].last_seen_ms = 0;
    table.entries[second_slot].last_seen_ms = UINT64_MAX;

    flow_table_expire(&table, 1);

    assert(table.total_flows == 1);
    assert(table.entries[first_slot].deleted);
    assert(!table.entries[first_slot].active);

    /* The second flow must remain searchable */
    flow_table_update(&table, &second, 50);

    const flow_entry_t *entry = find_flow(&table, &second);

    assert(entry != NULL);
    assert(entry->packets == 2);
    assert(entry->bytes == 250);
    assert(table.total_flows == 1);

    printf("[PASS] Tombstones preserve collision lookup\n");
}

/* Test 8: Deleted slots can be reused safely */
static void test_tombstone_reuse(void)
{
    flow_table_t table;
    flow_table_init(&table);

    packet_info_t first = create_udp_packet(
        0x0A000001,
        0x0A000002,
        50000,
        123
    );

    packet_info_t second = create_colliding_packet(
        &first,
        first.src_port,
        0
    );

    packet_info_t third = create_colliding_packet(
        &first,
        first.src_port,
        second.src_port
    );

    assert(test_flow_hash(&first) == test_flow_hash(&second));
    assert(test_flow_hash(&first) == test_flow_hash(&third));

    size_t first_slot = test_flow_hash(&first);

    flow_table_update(&table, &first, 100);
    flow_table_update(&table, &second, 200);

    table.entries[first_slot].last_seen_ms = 0;

    table.entries[
        (first_slot + 1) % FLOW_TABLE_SIZE
    ].last_seen_ms = UINT64_MAX;

    flow_table_expire(&table, 1);

    assert(table.total_flows == 1);

    /* Insert a third flow sharing the same initial hash */
    flow_table_update(&table, &third, 300);

    assert(table.total_flows == 2);

    const flow_entry_t *second_entry = find_flow(&table, &second);
    const flow_entry_t *third_entry = find_flow(&table, &third);

    assert(second_entry != NULL);
    assert(third_entry != NULL);

    assert(second_entry->packets == 1);
    assert(third_entry->packets == 1);

    assert(table.entries[first_slot].active);
    assert(!table.entries[first_slot].deleted);

    printf("[PASS] Tombstone slots are safely reused\n");
}

int main(void)
{
    printf("\n");
    printf("====================================\n");
    printf("       NetScope-C Flow Tests        \n");
    printf("====================================\n");

    test_flow_table_initialization();
    test_new_udp_flow();
    test_bidirectional_flow();
    test_different_ports_create_separate_flows();
    test_icmp_is_ignored();
    test_flow_expiration();
    test_tombstone_preserves_collision_lookup();
    test_tombstone_reuse();

    printf("------------------------------------\n");
    printf("All flow tests passed!\n");
    printf("====================================\n");

    return 0;
}
