
#include "capture.h"
#include "dashboard.h"
#include "parser.h"
#include "statistics.h"
#include "flow.h"
#include "ring_buffer.h"
#include "anomaly.h"
#include "json_export.h"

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

#define CAPTURE_ALERT_CAPACITY 1024U

static anomaly_alert_t captured_alerts[CAPTURE_ALERT_CAPACITY];
static size_t stored_alert_count = 0;
static uint64_t omitted_alert_count = 0;

static volatile sig_atomic_t stop_requested = 0;

static atomic_uint_fast64_t captured_packets = 0;
static atomic_uint_fast64_t dropped_packets = 0;

static uint64_t processed_packets = 0;
static int dashboard_mode = 0;

/* Traffic history for the dashboard */
static double traffic_history[DASHBOARD_HISTORY_SIZE];
static size_t traffic_history_count = 0;
static size_t traffic_history_next = 0;

/* Protect shared state modified by the consumer thread */
static pthread_mutex_t state_mutex = PTHREAD_MUTEX_INITIALIZER;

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

/* Return monotonic time in seconds */
static double monotonic_time_seconds(void)
{
    return (double)monotonic_time_ms() / 1000.0;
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
        printf("ARP REQUEST | %s asks for %s",
               sender_ip, target_ip);

    } else if (info->arp_opcode == 2) {
        printf("ARP REPLY | %s is at "
               "%02X:%02X:%02X:%02X:%02X:%02X",
               sender_ip,
               info->arp_sender_mac[0],
               info->arp_sender_mac[1],
               info->arp_sender_mac[2],
               info->arp_sender_mac[3],
               info->arp_sender_mac[4],
               info->arp_sender_mac[5]);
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
        printf("TCP | %s:%u -> %s:%u",
               src_ip,
               (unsigned int)info->src_port,
               dst_ip,
               (unsigned int)info->dst_port);

    } else if (info->transport == TRANSPORT_UDP) {
        printf("UDP | %s:%u -> %s:%u",
               src_ip,
               (unsigned int)info->src_port,
               dst_ip,
               (unsigned int)info->dst_port);

    } else if (info->ip_protocol == 1) {
        printf("ICMP | %s -> %s", src_ip, dst_ip);

    } else {
        printf("IP protocol %u | %s -> %s",
               (unsigned int)info->ip_protocol,
               src_ip, dst_ip);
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

    parser_status_t status = packet_parse(
        packet,
        length,
        &info
    );

    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];
    size_t alert_count = 0;
    uint64_t packet_number;

    pthread_mutex_lock(&state_mutex);

    processed_packets++;
    packet_number = processed_packets;

    /* Update traffic statistics */
    statistics_update(
        &statistics,
        &info,
        (uint32_t)length
    );

    if (status == PARSER_OK) {
        /* Update TCP and UDP flow tracking */
        flow_table_update(
            &flow_table,
            &info,
            (uint32_t)length
        );

        /* Run anomaly detection */
        alert_count = anomaly_engine_process(
            &anomaly_engine,
            &info,
            monotonic_time_ms(),
            alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        /* Store generated alerts */
        for (size_t i = 0; i < alert_count; i++) {
            if (stored_alert_count < CAPTURE_ALERT_CAPACITY) {
                captured_alerts[stored_alert_count++] = alerts[i];
            } else {
                omitted_alert_count++;
            }
        }
    }

    pthread_mutex_unlock(&state_mutex);

    /* Do not write to stdout while ncurses is active */
    if (!dashboard_mode) {
        if (status != PARSER_OK) {
            printf("[PACKET %llu] Parsing failed: %s | %zu bytes\n",
                   (unsigned long long)packet_number,
                   parser_status_string(status),
                   length);
            return;
        }

        printf("[PACKET %llu] ",
               (unsigned long long)packet_number);

        if (info.ether_type == 0x0800) {
            print_ipv4_packet(&info);

        } else if (info.ether_type == 0x0806) {
            print_arp_packet(&info);

        } else {
            printf("EtherType 0x%04X",
                   (unsigned int)info.ether_type);
        }

        printf(" | %zu bytes\n", length);

        for (size_t i = 0; i < alert_count; i++) {
            anomaly_engine_print_alert(&alerts[i]);
        }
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

    pthread_mutex_lock(&state_mutex);

    flow_table_expire(
        &flow_table,
        FLOW_IDLE_TIMEOUT_SECONDS
    );

    pthread_mutex_unlock(&state_mutex);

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

/* Count active network flows */
static uint64_t count_active_flows(void)
{
    uint64_t count = 0;

    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        if (flow_table.entries[i].active) {
            count++;
        }
    }

    return count;
}

/* Build a consistent dashboard snapshot */
static void create_dashboard_snapshot(
    dashboard_data_t *data,
    double elapsed_seconds,
    double packets_per_second,
    double throughput_mbps
)
{
    memset(data, 0, sizeof(*data));

    pthread_mutex_lock(&state_mutex);

    data->statistics = statistics;
    data->processed_packets = processed_packets;
    data->active_flows = count_active_flows();
    data->total_alerts = anomaly_engine.total_alerts;

    /*
     * Select the five most recently active flows.
     * The flow table is copied while holding the mutex.
     */
    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        const flow_entry_t *candidate = &flow_table.entries[i];

        if (!candidate->active) {
            continue;
        }

        size_t position = data->flow_count;

        if (position >= DASHBOARD_MAX_FLOWS) {
            position = DASHBOARD_MAX_FLOWS - 1;

            if (candidate->last_seen_ms <=
                data->flows[position].last_seen_ms) {
                continue;
            }
        } else {
            data->flow_count++;
        }

        while (position > 0 &&
               candidate->last_seen_ms >
               data->flows[position - 1].last_seen_ms) {
            data->flows[position] = data->flows[position - 1];
            position--;
        }

        data->flows[position] = *candidate;
    }

    /* Copy the five most recent alerts */
    size_t alert_start =
        stored_alert_count > DASHBOARD_MAX_ALERTS
        ? stored_alert_count - DASHBOARD_MAX_ALERTS
        : 0;

    for (size_t i = alert_start;
         i < stored_alert_count;
         i++) {
        data->alerts[data->alert_count++] = captured_alerts[i];
    }

    pthread_mutex_unlock(&state_mutex);

    data->captured_packets = atomic_load(&captured_packets);
    data->dropped_packets = atomic_load(&dropped_packets);
    data->buffer_queued = ring_buffer_count(&packet_buffer);
    data->buffer_capacity = RING_BUFFER_CAPACITY;
    data->drop_percentage = data->captured_packets > 0
        ? (double)data->dropped_packets * 100.0 /
          (double)data->captured_packets
        : 0.0;

    data->elapsed_seconds = elapsed_seconds;
    data->packets_per_second = packets_per_second;
    data->throughput_mbps = throughput_mbps;

    /* Copy traffic history in chronological order */
    data->traffic_history_count = traffic_history_count;

    size_t start =
        traffic_history_count == DASHBOARD_HISTORY_SIZE
        ? traffic_history_next
        : 0;

    for (size_t i = 0; i < traffic_history_count; i++) {
        size_t index = (start + i) % DASHBOARD_HISTORY_SIZE;
        data->traffic_history[i] = traffic_history[index];
    }
}

/* Start live packet capture */
int capture_start(const char *interface, int cli_mode)
{
    char error_buffer[PCAP_ERRBUF_SIZE];

    /*
     * Default mode: dashboard.
     * --cli mode: classic packet output.
     */
    dashboard_mode = !cli_mode;

    pcap_t *handle = pcap_open_live(
        interface,
        BUFSIZ,
        1,
        1000,
        error_buffer
    );

    if (handle == NULL) {
        fprintf(stderr, "[ERROR] Capture failed: %s\n",
                error_buffer);
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr,
                "[ERROR] Unsupported link-layer type\n");

        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Initialize application modules */
    statistics_init(&statistics);
    flow_table_init(&flow_table);
    anomaly_engine_init(&anomaly_engine);

    processed_packets = 0;
    stored_alert_count = 0;
    omitted_alert_count = 0;

    memset(traffic_history, 0, sizeof(traffic_history));
    traffic_history_count = 0;
    traffic_history_next = 0;

    atomic_store(&captured_packets, 0);
    atomic_store(&dropped_packets, 0);

    stop_requested = 0;

    /* Initialize ring buffer */
    if (ring_buffer_init(&packet_buffer) != 0) {
        fprintf(stderr,
                "[ERROR] Could not initialize ring buffer\n");

        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Initialize ncurses only in dashboard mode */
    if (dashboard_mode && dashboard_init() != 0) {
        fprintf(stderr,
                "[ERROR] Could not initialize terminal dashboard\n");

        ring_buffer_destroy(&packet_buffer);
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
        if (dashboard_mode) {
            dashboard_end();
        }

        fprintf(stderr,
                "[ERROR] Could not register SIGINT handler\n");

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
        sigaction(SIGINT, &previous_action, NULL);

        if (dashboard_mode) {
            dashboard_end();
        }

        fprintf(stderr,
                "[ERROR] Could not create consumer thread: %d\n",
                thread_error);

        ring_buffer_destroy(&packet_buffer);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (!dashboard_mode) {
        printf("====================================\n");
        printf("       NetScope-C Architecture      \n");
        printf("====================================\n");

        printf("[INFO] Interface: %s\n", interface);
        printf("[INFO] Producer: libpcap\n");
        printf("[INFO] Consumer: pthread\n");
        printf("[INFO] Ring buffer capacity: %d packets\n",
               RING_BUFFER_CAPACITY);

        printf("[INFO] Anomaly detection: enabled\n");
        printf("[INFO] Detection window: %u ms\n",
               ANOMALY_WINDOW_MS);

        printf("[INFO] JSON export: enabled\n");
        printf("[INFO] Alert storage capacity: %u\n",
               CAPTURE_ALERT_CAPACITY);

        printf("[INFO] Press Ctrl+C to stop.\n\n");
        fflush(stdout);
    }

    int capture_error = 0;

    double start_time = monotonic_time_seconds();
    double previous_time = start_time;

    uint64_t previous_packets = 0;
    uint64_t previous_bytes = 0;

    /*
     * Producer loop.
     * The main thread also refreshes the dashboard.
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
            if (!dashboard_mode) {
                fprintf(stderr,
                        "[ERROR] Capture error: %s\n",
                        pcap_geterr(handle));
            }

            capture_error = 1;
            break;
        }

        if (dashboard_mode) {
            double current_time = monotonic_time_seconds();
            double interval = current_time - previous_time;

            uint64_t current_packets =
                atomic_load(&captured_packets);

            uint64_t current_bytes;

            dashboard_data_t data;

            pthread_mutex_lock(&state_mutex);
            current_bytes = statistics.total_bytes;
            pthread_mutex_unlock(&state_mutex);

            double packet_rate = 0.0;
            double throughput = 0.0;

            if (interval > 0.0) {
                packet_rate =
                    (double)(current_packets - previous_packets)
                    / interval;

                throughput =
                    (double)(current_bytes - previous_bytes)
                    * 8.0 / interval / 1000000.0;
            }

            /* Update rolling traffic history */
            traffic_history[traffic_history_next] = packet_rate;

            traffic_history_next =
                (traffic_history_next + 1) % DASHBOARD_HISTORY_SIZE;

            if (traffic_history_count < DASHBOARD_HISTORY_SIZE) {
                traffic_history_count++;
            }

            create_dashboard_snapshot(
                &data,
                current_time - start_time,
                packet_rate,
                throughput
            );

            dashboard_render(&data, interface);

            if (dashboard_should_quit()) {
                stop_requested = 1;
            }

            previous_time = current_time;
            previous_packets = current_packets;
            previous_bytes = current_bytes;
        }
    }

    /* Restore previous signal handler */
    sigaction(SIGINT, &previous_action, NULL);

    /* Stop packet capture */
    pcap_close(handle);

    /* Restore terminal before displaying text output */
    if (dashboard_mode) {
        dashboard_end();
    }

    /* Close buffer; consumer drains pending packets */
    ring_buffer_close(&packet_buffer);

    /* Wait for consumer to finish */
    thread_error = pthread_join(consumer, NULL);

    if (thread_error != 0) {
        fprintf(stderr,
                "[ERROR] Could not join consumer thread: %d\n",
                thread_error);

        capture_error = 1;
    }

    /* Export JSON report after all packets are processed */
    printf("\n[INFO] Exporting JSON report...\n");

    int export_result = json_export_report(
        "netscope_report.json",
        interface,
        &statistics,
        &flow_table,
        captured_alerts,
        stored_alert_count,
        atomic_load(&captured_packets),
        processed_packets,
        atomic_load(&dropped_packets),
        anomaly_engine.total_alerts,
        anomaly_engine.untracked_sources,
        omitted_alert_count
    );

    if (export_result == 0) {
        printf("[INFO] JSON report saved: netscope_report.json\n");
        printf("[INFO] Exported alerts: %zu\n",
               stored_alert_count);
        printf("[INFO] Omitted alerts: %llu\n",
               (unsigned long long)omitted_alert_count);
    } else {
        fprintf(stderr,
                "[ERROR] Could not export JSON report\n");
        capture_error = 1;
    }

    /* Capture summary */
    printf("\n====================================\n");
    printf("          Capture Summary           \n");
    printf("====================================\n");

    printf("Captured packets : %llu\n",
           (unsigned long long)atomic_load(&captured_packets));

    printf("Processed packets: %llu\n",
           (unsigned long long)processed_packets);

    printf("Dropped packets  : %llu\n",
           (unsigned long long)atomic_load(&dropped_packets));

    printf("Anomaly alerts   : %llu\n",
           (unsigned long long)anomaly_engine.total_alerts);

    printf("\n");

    statistics_print(&statistics);
    flow_table_print(&flow_table);

    printf("\n====================================\n");
    printf("       Anomaly Detection Summary    \n");
    printf("====================================\n");

    printf("Total alerts: %llu\n",
           (unsigned long long)anomaly_engine.total_alerts);

    printf("Untracked sources: %llu\n",
           (unsigned long long)anomaly_engine.untracked_sources);

    printf("====================================\n");

    /* Release resources */
    ring_buffer_destroy(&packet_buffer);

    return capture_error ? EXIT_FAILURE : EXIT_SUCCESS;
}
