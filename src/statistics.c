
#include "statistics.h"

#include <stdio.h>
#include <string.h>

/* Find an existing IP or allocate an empty entry */
static ip_statistics_t *find_or_create_ip(
    statistics_t *stats,
    uint32_t ip_address
)
{
    ip_statistics_t *empty_entry = NULL;

    for (size_t i = 0; i < TOP_TALKERS_CAPACITY; i++) {
        ip_statistics_t *entry = &stats->ip_stats[i];

        if (entry->active) {
            if (entry->ip_address == ip_address) {
                return entry;
            }
        } else if (empty_entry == NULL) {
            empty_entry = entry;
        }
    }

    if (empty_entry == NULL) {
        stats->untracked_packets++;
        return NULL;
    }

    empty_entry->ip_address = ip_address;
    empty_entry->active = true;

    stats->tracked_ips++;

    return empty_entry;
}

/* Calculate total bytes for an IP */
static uint64_t ip_total_bytes(const ip_statistics_t *entry)
{
    return entry->bytes_sent + entry->bytes_received;
}

/* Initialize statistics */
void statistics_init(statistics_t *stats)
{
    if (stats == NULL) {
        return;
    }

    memset(stats, 0, sizeof(*stats));

    clock_gettime(CLOCK_MONOTONIC, &stats->start_time);
}

/* Update packet and IP statistics */
void statistics_update(
    statistics_t *stats,
    const packet_info_t *packet,
    uint32_t packet_size
)
{
    if (stats == NULL || packet == NULL) {
        return;
    }

    stats->total_packets++;
    stats->total_bytes += packet_size;

    /* Protocol statistics */
    if (packet->ether_type == 0x0806) {
        stats->arp_packets++;
        return;
    }

    if (packet->ether_type != 0x0800) {
        stats->other_packets++;
        return;
    }

    switch (packet->transport) {
        case TRANSPORT_TCP:
            stats->tcp_packets++;
            break;

        case TRANSPORT_UDP:
            stats->udp_packets++;
            break;

        case TRANSPORT_NONE:
        default:
            if (packet->ip_protocol == 1) {
                stats->icmp_packets++;
            } else {
                stats->other_packets++;
            }
            break;
    }

    /* Top Talkers: IPv4 source and destination */
    ip_statistics_t *source = find_or_create_ip(
        stats,
        packet->src_ip
    );

    ip_statistics_t *destination = find_or_create_ip(
        stats,
        packet->dst_ip
    );

    if (source != NULL) {
        source->packets_sent++;
        source->bytes_sent += packet_size;
    }

    if (destination != NULL) {
        destination->packets_received++;
        destination->bytes_received += packet_size;
    }
}

/* Print Top Talkers */
static void statistics_print_top_talkers(
    const statistics_t *stats
)
{
    const ip_statistics_t *top[TOP_TALKERS_DISPLAY] = {0};

    for (size_t i = 0; i < TOP_TALKERS_CAPACITY; i++) {
        const ip_statistics_t *candidate = &stats->ip_stats[i];

        if (!candidate->active) {
            continue;
        }

        for (size_t j = 0; j < TOP_TALKERS_DISPLAY; j++) {
            if (top[j] == NULL ||
                ip_total_bytes(candidate) > ip_total_bytes(top[j])) {

                for (size_t k = TOP_TALKERS_DISPLAY - 1; k > j; k--) {
                    top[k] = top[k - 1];
                }

                top[j] = candidate;
                break;
            }
        }
    }

    printf("\n");
    printf("====================================\n");
    printf("       NetScope-C Top Talkers       \n");
    printf("====================================\n");

    printf("Tracked IP addresses: %llu\n",
           (unsigned long long)stats->tracked_ips);

    printf("Untracked packets:    %llu\n",
           (unsigned long long)stats->untracked_packets);

    printf("------------------------------------\n");

    printf("%-16s %10s %10s %14s %14s\n",
           "IP Address",
           "Sent",
           "Received",
           "Bytes Sent",
           "Bytes Received");

    printf("--------------------------------------------------------------------------\n");

    for (size_t i = 0; i < TOP_TALKERS_DISPLAY; i++) {
        if (top[i] == NULL) {
            break;
        }

        uint32_t ip = top[i]->ip_address;

        printf(
            "%u.%u.%u.%u %10llu %10llu %14llu %14llu\n",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF,
            (unsigned long long)top[i]->packets_sent,
            (unsigned long long)top[i]->packets_received,
            (unsigned long long)top[i]->bytes_sent,
            (unsigned long long)top[i]->bytes_received
        );
    }

    printf("====================================\n");
}

/* Print global statistics */
void statistics_print(const statistics_t *stats)
{
    if (stats == NULL) {
        return;
    }

    struct timespec end_time;
    clock_gettime(CLOCK_MONOTONIC, &end_time);

    double elapsed_seconds =
        (double)(end_time.tv_sec - stats->start_time.tv_sec) +
        (double)(end_time.tv_nsec - stats->start_time.tv_nsec) / 1e9;

    double throughput_mbps = 0.0;
    double packets_per_second = 0.0;

    if (elapsed_seconds > 0.0) {
        throughput_mbps =
            ((double)stats->total_bytes * 8.0) /
            (elapsed_seconds * 1000000.0);

        packets_per_second =
            (double)stats->total_packets / elapsed_seconds;
    }

    printf("\n");
    printf("====================================\n");
    printf("       NetScope-C Statistics        \n");
    printf("====================================\n");

    printf("Total packets:  %llu\n",
           (unsigned long long)stats->total_packets);

    printf("------------------------------------\n");

    printf("TCP packets:    %llu\n",
           (unsigned long long)stats->tcp_packets);

    printf("UDP packets:    %llu\n",
           (unsigned long long)stats->udp_packets);

    printf("ICMP packets:   %llu\n",
           (unsigned long long)stats->icmp_packets);

    printf("ARP packets:    %llu\n",
           (unsigned long long)stats->arp_packets);

    printf("Other packets:  %llu\n",
           (unsigned long long)stats->other_packets);

    printf("------------------------------------\n");

    printf("Total bytes:    %llu bytes\n",
           (unsigned long long)stats->total_bytes);

    printf("Total MB:       %.6f MB\n",
           (double)stats->total_bytes / 1000000.0);

    printf("------------------------------------\n");

    printf("Duration:       %.2f seconds\n", elapsed_seconds);
    printf("Throughput:     %.6f Mbps\n", throughput_mbps);
    printf("Packet rate:    %.2f packets/sec\n", packets_per_second);

    printf("====================================\n");

    statistics_print_top_talkers(stats);
}
