#ifndef NETSCOPE_JSON_EXPORT_H
#define NETSCOPE_JSON_EXPORT_H

#include <stddef.h>
#include <stdint.h>

#include "statistics.h"
#include "flow.h"
#include "anomaly.h"

int json_export_report(
    const char *filename,
    const char *interface_name,
    const statistics_t *stats,
    const flow_table_t *flows,
    const anomaly_alert_t *alerts,
    size_t alert_count,
    uint64_t captured_packets,
    uint64_t processed_packets,
    uint64_t dropped_packets,
    uint64_t total_alerts,
    uint64_t untracked_sources,
    uint64_t omitted_alerts
);

#endif
