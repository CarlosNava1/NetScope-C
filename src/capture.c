
#include "capture.h"
#include "parser.h"
#include "statistics.h"
#include "flow.h"
#include "ring_buffer.h"
#include "anomaly.h"

#include <arpa/inet.h>
#include <pcap.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Capture state */
static statistics_t statistics;
static flow_table_t flow_table;
static ring_buffer_t packet_buffer;
static anomaly_engine_t anomaly_engine;

static volatile sig_atomic_t stop_requested = 0;

static atomic_uint_fast64_t captured_packets = 0;
static atomic_uint_fast64_t dropped_packets = 0;

static uint64_t processed_packets = 0;

/* Handle Ctrl+C */
static void handle_sigint(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

/* Return monotonic time in milliseconds */
static uint64_t monotonic_time_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }

    return (uint64_t)ts.tv_sec * 1000ULL +
           (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* Print ARP packet information */
static void print_arp_packet(const packet_info_t *info)
{
    char sender_ip[INET_ADDRSTRLEN];
    char target_ip[INET_ADDRSTRLEN];

    struct in_addr sender_addr = {
        .s_addr = htonl(info->arp_sender_ip)
    };

    struct in_addr target_addr = {
        .s_addr = htonl(info->arp_target_ip)
    };

    if (inet_ntop(AF_INET, &sender_addr,
                  sender_ip, sizeof(sender_ip)) == NULL ||
        inet_ntop(AF_INET, &target_addr,
                  target_ip, sizeof(target_ip)) == NULL) {
        printf("ARP | Address conversion error\n");
        return;
    }

    if (info->arp_opcode == 1) {
        printf(
            "ARP REQUEST | %s asks for %s",
            sender_ip,
            target_ip
        );

    } else if (info->arp_opcode == 2) {
        printf(
            "ARP REPLY | %s is at "
            "%02X:%02X:%02X:%02X:%02X:%02X",
            sender_ip,
            info->arp_sender_mac[0],
            info->arp_sender_mac[1],
            info->arp_sender_mac[2],
            info->arp_sender_mac[3],
            info->arp_sender_mac[4],
            info->arp_sender_mac[5]
        );
    }
}

/* Print IPv4 packet information */
static void print_ipv4_packet(const packet_info_t *info)
{
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    struct in_addr src_addr = {
        .s_addr = htonl(info->src_ip)
    };

    struct in_addr dst_addr = {
        .s_addr = htonl(info->dst_ip)
    };

    if (inet_ntop(AF_INET, &src_addr,
                  src_ip, sizeof(src_ip)) == NULL ||
        inet_ntop(AF_INET, &dst_addr,
                  dst_ip, sizeof(dst_ip)) == NULL) {
        printf("IPv4 | Address conversion error");
        return;
    }

    printf("IPv4 | ");

    if (info->transport == TRANSPORT_TCP) {
        printf(
            "TCP | %s:%u -> %s:%u",
            src_ip,
            (unsigned int)info->src_port,
            dst_ip,
            (unsigned int)info->dst_port
        );

    } else if (info->transport == TRANSPORT_UDP) {
        printf(
            "UDP | %s:%u -> %s:%u",
            src_ip,
            (unsigned int)info->src_port,
            dst_ip,
            (unsigned int)info->dst_port
        );

    } else if (info->ip_protocol == 1) {
        printf(
            "ICMP | %s -> %s",
            src_ip,
            dst_ip
        );

    } else {
        printf(
            "IP protocol %u | %s -> %s",
            (unsigned int)info->ip_protocol,
            src_ip,
            dst_ip
        );
    }

    if (info->fragmented) {
        printf(" | Fragmented");
    }
}

/* Process one packet in the consumer thread */
static void process_packet(const uint8_t *packet, size_t length)
{
    packet_info_t info;
    memset(&info, 0, sizeof(info));

    processed_packets++;

    parser_status_t status = packet_parse(
        packet,
        length,
        &info
    );

    /* Update global traffic statistics */
    statistics_update(
        &statistics,
        &info,
        (uint32_t)length
    );

    if (status != PARSER_OK) {
        printf(
            "[PACKET %llu] Parsing failed: %s | %zu bytes\n",
            (unsigned long long)processed_packets,
            parser_status_string(status),
            length
        );
        return;
    }

    /* Update TCP and UDP flow tracking */
    flow_table_update(
        &flow_table,
        &info,
        (uint32_t)length
    );

    /* Print packet information */
    printf(
        "[PACKET %llu] ",
        (unsigned long long)processed_packets
    );

    if (info.ether_type == 0x0800) {
        print_ipv4_packet(&info);

    } else if (info.ether_type == 0x0806) {
        print_arp_packet(&info);

    } else {
        printf(
            "EtherType 0x%04X",
            (unsigned int)info.ether_type
        );
    }

    printf(" | %zu bytes\n", length);

    /*
     * Run anomaly detection.
     * This executes exclusively in the consumer thread.
     */
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    size_t alert_count = anomaly_engine_process(
        &anomaly_engine,
        &info,
        monotonic_time_ms(),
        alerts,
        ANOMALY_MAX_ALERTS_PER_PACKET
    );

    /* Display generated alerts */
    for (size_t i = 0; i < alert_count; i++) {
        anomaly_engine_print_alert(&alerts[i]);
    }
}

/* Consumer thread */
static void *consumer_thread(void *argument)
{
    ring_buffer_t *buffer = argument;
    packet_buffer_item_t item;

    while (ring_buffer_pop(buffer, &item)) {
        process_packet(item.data, item.length);
        free(item.data);
    }

    /* Final flow expiration */
    flow_table_expire(
        &flow_table,
        FLOW_IDLE_TIMEOUT_SECONDS
    );

    return NULL;
}

/* Producer callback: copy packets into the ring buffer */
static void packet_handler(
    unsigned char *user_data,
    const struct pcap_pkthdr *header,
    const unsigned char *packet
)
{
    ring_buffer_t *buffer = (ring_buffer_t *)user_data;

    atomic_fetch_add(&captured_packets, 1);

    if (!ring_buffer_try_push(
            buffer,
            packet,
            header->caplen)) {

        atomic_fetch_add(&dropped_packets, 1);
    }
}

/* Start live packet capture */
int capture_start(const char *interface)
{
    char error_buffer[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        interface,
        BUFSIZ,
        1,
        1000,
        error_buffer
    );

    if (handle == NULL) {
        fprintf(
            stderr,
            "[ERROR] Capture failed: %s\n",
            error_buffer
        );
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(
            stderr,
            "[ERROR] Unsupported link-layer type\n"
        );

        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Initialize application modules */
    statistics_init(&statistics);
    flow_table_init(&flow_table);
    anomaly_engine_init(&anomaly_engine);

    processed_packets = 0;

    atomic_store(&captured_packets, 0);
    atomic_store(&dropped_packets, 0);

    stop_requested = 0;

    /* Initialize ring buffer */
    if (ring_buffer_init(&packet_buffer) != 0) {
        fprintf(
            stderr,
            "[ERROR] Could not initialize ring buffer\n"
        );

        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Register Ctrl+C handler */
    struct sigaction action;
    struct sigaction previous_action;

    memset(&action, 0, sizeof(action));

    action.sa_handler = handle_sigint;
    sigemptyset(&action.sa_mask);

    if (sigaction(SIGINT, &action, &previous_action) != 0) {
        fprintf(
            stderr,
            "[ERROR] Could not register SIGINT handler\n"
        );

        ring_buffer_destroy(&packet_buffer);
        pcap_close(handle);

        return EXIT_FAILURE;
    }

    /* Start consumer thread */
    pthread_t consumer;

    int thread_error = pthread_create(
        &consumer,
        NULL,
        consumer_thread,
        &packet_buffer
    );

    if (thread_error != 0) {
        fprintf(
            stderr,
            "[ERROR] Could not create consumer thread: %d\n",
            thread_error
        );

        sigaction(SIGINT, &previous_action, NULL);

        ring_buffer_destroy(&packet_buffer);
        pcap_close(handle);

        return EXIT_FAILURE;
    }

    /* Display startup information */
    printf("====================================\n");
    printf("       NetScope-C Architecture      \n");
    printf("====================================\n");

    printf("[INFO] Interface: %s\n", interface);
    printf("[INFO] Producer: libpcap\n");
    printf("[INFO] Consumer: pthread\n");
    printf(
        "[INFO] Ring buffer capacity: %d packets\n",
        RING_BUFFER_CAPACITY
    );

    printf("[INFO] Anomaly detection: enabled\n");
    printf("[INFO] Detection window: %u ms\n",
           ANOMALY_WINDOW_MS);

    printf("[INFO] Press Ctrl+C to stop.\n\n");

    fflush(stdout);

    int capture_error = 0;

    /*
     * Producer loop.
     * Capture packets in batches and periodically
     * check the shutdown flag.
     */
    while (!stop_requested) {
        int result = pcap_dispatch(
            handle,
            64,
            packet_handler,
            (unsigned char *)&packet_buffer
        );

        if (result == PCAP_ERROR_BREAK) {
            break;
        }

        if (result == PCAP_ERROR) {
            fprintf(
                stderr,
                "[ERROR] Capture error: %s\n",
                pcap_geterr(handle)
            );

            capture_error = 1;
            break;
        }
    }

    /* Restore previous signal handler */
    sigaction(SIGINT, &previous_action, NULL);

    /* Stop packet capture */
    pcap_close(handle);

    /*
     * Close the ring buffer.
     * The consumer drains pending packets before exiting.
     */
    ring_buffer_close(&packet_buffer);

    /* Wait for consumer to finish */
    thread_error = pthread_join(consumer, NULL);

    if (thread_error != 0) {
        fprintf(
            stderr,
            "[ERROR] Could not join consumer thread: %d\n",
            thread_error
        );

        capture_error = 1;
    }

    /* Capture summary */
    printf("\n====================================\n");
    printf("          Capture Summary           \n");
    printf("====================================\n");

    printf(
        "Captured packets : %llu\n",
        (unsigned long long)atomic_load(&captured_packets)
    );

    printf(
        "Processed packets: %llu\n",
        (unsigned long long)processed_packets
    );

    printf(
        "Dropped packets  : %llu\n",
        (unsigned long long)atomic_load(&dropped_packets)
    );

    printf(
        "Anomaly alerts   : %llu\n",
        (unsigned long long)anomaly_engine.total_alerts
    );

    printf("\n");

    /* Display statistics */
    statistics_print(&statistics);

    /* Display tracked network flows */
    flow_table_print(&flow_table);

    /* Display anomaly detection summary */
    printf("\n====================================\n");
    printf("       Anomaly Detection Summary    \n");
    printf("====================================\n");

    printf(
        "Total alerts: %llu\n",
        (unsigned long long)anomaly_engine.total_alerts
    );

    printf(
        "Untracked sources: %llu\n",
        (unsigned long long)anomaly_engine.untracked_sources
    );

    printf("====================================\n");

    /* Release resources */
    ring_buffer_destroy(&packet_buffer);

    return capture_error ? EXIT_FAILURE : EXIT_SUCCESS;
}
