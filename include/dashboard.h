#ifndef NETSCOPE_DASHBOARD_H
#define NETSCOPE_DASHBOARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "statistics.h"
#include "flow.h"
#include "anomaly.h"

#define DASHBOARD_MAX_FLOWS 5
#define DASHBOARD_MAX_ALERTS 5
#define DASHBOARD_HISTORY_SIZE 40

typedef struct {
    statistics_t statistics;

    uint64_t captured_packets;
    uint64_t dropped_packets;
    uint64_t processed_packets;
    uint64_t active_flows;
    uint64_t total_alerts;

    double packets_per_second;
    double throughput_mbps;
    double elapsed_seconds;
    size_t buffer_queued;
    size_t buffer_capacity;
    double drop_percentage;

    flow_entry_t flows[DASHBOARD_MAX_FLOWS];
    size_t flow_count;

    anomaly_alert_t alerts[DASHBOARD_MAX_ALERTS];
    size_t alert_count;

    double traffic_history[DASHBOARD_HISTORY_SIZE];
    size_t traffic_history_count;

} dashboard_data_t;

int dashboard_init(void);

void dashboard_render(
    const dashboard_data_t *data,
    const char *interface
);

bool dashboard_should_quit(void);

void dashboard_end(void);

#endif
