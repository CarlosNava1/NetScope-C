#ifndef NETSCOPE_ANOMALY_H
#define NETSCOPE_ANOMALY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "packet.h"

#define ANOMALY_WINDOW_MS 10000U

#define ANOMALY_TRACKED_SOURCES 256U
#define ANOMALY_PORT_SCAN_THRESHOLD 20U
#define ANOMALY_IP_SCAN_THRESHOLD 20U
#define ANOMALY_SYN_FLOOD_THRESHOLD 100U
#define ANOMALY_TRAFFIC_SPIKE_THRESHOLD 500U

#define ANOMALY_MAX_ALERTS_PER_PACKET 4U

#define ANOMALY_TCP_FLAG_SYN 0x02U
#define ANOMALY_TCP_FLAG_ACK 0x10U

typedef enum {
    ANOMALY_PORT_SCAN = 0,
    ANOMALY_SYN_FLOOD,
    ANOMALY_IP_SCAN,
    ANOMALY_TRAFFIC_SPIKE
} anomaly_type_t;

typedef enum {
    ANOMALY_SEVERITY_MEDIUM = 1,
    ANOMALY_SEVERITY_HIGH
} anomaly_severity_t;

typedef struct {
    anomaly_type_t type;
    anomaly_severity_t severity;
    uint32_t source_ip;
    uint32_t event_count;
    uint64_t timestamp_ms;
} anomaly_alert_t;

typedef struct {
    bool active;
    uint32_t source_ip;

    uint64_t window_start_ms;
    uint64_t last_seen_ms;

    uint16_t destination_ports[ANOMALY_PORT_SCAN_THRESHOLD];
    uint16_t port_count;

    uint32_t destination_ips[ANOMALY_IP_SCAN_THRESHOLD];
    uint16_t destination_count;

    uint32_t syn_count;

    bool port_scan_alerted;
    bool ip_scan_alerted;
    bool syn_flood_alerted;
} anomaly_source_t;

typedef struct {
    anomaly_source_t sources[ANOMALY_TRACKED_SOURCES];

    uint64_t global_window_start_ms;
    uint32_t global_packet_count;

    bool initialized;
    bool traffic_spike_alerted;

    uint64_t total_alerts;
    uint64_t untracked_sources;
} anomaly_engine_t;

void anomaly_engine_init(anomaly_engine_t *engine);

size_t anomaly_engine_process(
    anomaly_engine_t *engine,
    const packet_info_t *packet,
    uint64_t timestamp_ms,
    anomaly_alert_t *alerts,
    size_t alert_capacity
);

const char *anomaly_type_string(anomaly_type_t type);

const char *anomaly_severity_string(anomaly_severity_t severity);

void anomaly_engine_print_alert(const anomaly_alert_t *alert);

#endif
