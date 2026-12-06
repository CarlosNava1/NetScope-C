
#ifndef NETSCOPE_STATISTICS_H
#define NETSCOPE_STATISTICS_H

#include <stdint.h>
#include <time.h>

#include "packet.h"

#define TOP_TALKERS_CAPACITY 256
#define TOP_TALKERS_DISPLAY 10

typedef struct {
    uint32_t ip_address;

    uint64_t packets_sent;
    uint64_t packets_received;

    uint64_t bytes_sent;
    uint64_t bytes_received;

    bool active;
} ip_statistics_t;

typedef struct {
    uint64_t total_packets;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t icmp_packets;
    uint64_t arp_packets;
    uint64_t other_packets;
    uint64_t total_bytes;

    /* Top Talkers */
    ip_statistics_t ip_stats[TOP_TALKERS_CAPACITY];
    uint64_t tracked_ips;
    uint64_t untracked_packets;

    struct timespec start_time;
} statistics_t;

void statistics_init(statistics_t *stats);

void statistics_update(
    statistics_t *stats,
    const packet_info_t *packet,
    uint32_t packet_size
);

void statistics_print(const statistics_t *stats);

#endif
