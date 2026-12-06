#include "anomaly.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static void reset_source_window(
    anomaly_source_t *source,
    uint64_t timestamp_ms
)
{
    source->window_start_ms = timestamp_ms;
    source->last_seen_ms = timestamp_ms;

    source->port_count = 0;
    source->destination_count = 0;
    source->syn_count = 0;

    source->port_scan_alerted = false;
    source->ip_scan_alerted = false;
    source->syn_flood_alerted = false;

    memset(source->destination_ports, 0,
           sizeof(source->destination_ports));

    memset(source->destination_ips, 0,
           sizeof(source->destination_ips));
}

static anomaly_source_t *get_source(
    anomaly_engine_t *engine,
    uint32_t source_ip,
    uint64_t timestamp_ms
)
{
    anomaly_source_t *empty_slot = NULL;
    anomaly_source_t *oldest_slot = NULL;

    for (size_t i = 0; i < ANOMALY_TRACKED_SOURCES; i++) {
        anomaly_source_t *source = &engine->sources[i];

        if (source->active && source->source_ip == source_ip) {
            if (timestamp_ms < source->window_start_ms ||
                timestamp_ms - source->window_start_ms >=
                    ANOMALY_WINDOW_MS) {
                reset_source_window(source, timestamp_ms);
            }

            source->last_seen_ms = timestamp_ms;
            return source;
        }

        if (!source->active && empty_slot == NULL) {
            empty_slot = source;
        }

        if (source->active &&
            (oldest_slot == NULL ||
             source->last_seen_ms < oldest_slot->last_seen_ms)) {
            oldest_slot = source;
        }
    }

    anomaly_source_t *selected = empty_slot;

    if (selected == NULL) {
        selected = oldest_slot;
        engine->untracked_sources++;
    }

    if (selected == NULL) {
        return NULL;
    }

    memset(selected, 0, sizeof(*selected));

    selected->active = true;
    selected->source_ip = source_ip;

    reset_source_window(selected, timestamp_ms);

    return selected;
}

static bool add_destination_port(
    anomaly_source_t *source,
    uint16_t port
)
{
    for (uint16_t i = 0; i < source->port_count; i++) {
        if (source->destination_ports[i] == port) {
            return false;
        }
    }

    if (source->port_count >= ANOMALY_PORT_SCAN_THRESHOLD) {
        return false;
    }

    source->destination_ports[source->port_count++] = port;
    return true;
}

static bool add_destination_ip(
    anomaly_source_t *source,
    uint32_t destination_ip
)
{
    for (uint16_t i = 0; i < source->destination_count; i++) {
        if (source->destination_ips[i] == destination_ip) {
            return false;
        }
    }

    if (source->destination_count >= ANOMALY_IP_SCAN_THRESHOLD) {
        return false;
    }

    source->destination_ips[source->destination_count++] =
        destination_ip;

    return true;
}

static bool append_alert(
    anomaly_engine_t *engine,
    anomaly_alert_t *alerts,
    size_t capacity,
    size_t *count,
    anomaly_type_t type,
    anomaly_severity_t severity,
    uint32_t source_ip,
    uint32_t event_count,
    uint64_t timestamp_ms
)
{
    if (*count >= capacity) {
        return false;
    }

    anomaly_alert_t *alert = &alerts[*count];

    alert->type = type;
    alert->severity = severity;
    alert->source_ip = source_ip;
    alert->event_count = event_count;
    alert->timestamp_ms = timestamp_ms;

    (*count)++;
    engine->total_alerts++;

    return true;
}

void anomaly_engine_init(anomaly_engine_t *engine)
{
    if (engine == NULL) {
        return;
    }

    memset(engine, 0, sizeof(*engine));
}

size_t anomaly_engine_process(
    anomaly_engine_t *engine,
    const packet_info_t *packet,
    uint64_t timestamp_ms,
    anomaly_alert_t *alerts,
    size_t alert_capacity
)
{
    if (engine == NULL || packet == NULL ||
        alerts == NULL || alert_capacity == 0) {
        return 0;
    }

    size_t alert_count = 0;

    /* Initialize or reset the global traffic window. */
    if (!engine->initialized) {
        engine->initialized = true;
        engine->global_window_start_ms = timestamp_ms;
    } else if (
        timestamp_ms < engine->global_window_start_ms ||
        timestamp_ms - engine->global_window_start_ms >=
            ANOMALY_WINDOW_MS
    ) {
        engine->global_window_start_ms = timestamp_ms;
        engine->global_packet_count = 0;
        engine->traffic_spike_alerted = false;
    }

    /* Count successfully parsed packets globally. */
    engine->global_packet_count++;

    if (!engine->traffic_spike_alerted &&
        engine->global_packet_count >=
            ANOMALY_TRAFFIC_SPIKE_THRESHOLD) {

        if (append_alert(
                engine, alerts, alert_capacity, &alert_count,
                ANOMALY_TRAFFIC_SPIKE,
                ANOMALY_SEVERITY_MEDIUM,
                0,
                engine->global_packet_count,
                timestamp_ms)) {
            engine->traffic_spike_alerted = true;
        }
    }

    if (packet->ip_version != 4 || packet->src_ip == 0) {
        return alert_count;
    }

    anomaly_source_t *source = get_source(
        engine,
        packet->src_ip,
        timestamp_ms
    );

    if (source == NULL) {
        return alert_count;
    }

    /* Detect connections to many different destination ports. */
    if (packet->transport == TRANSPORT_TCP ||
        packet->transport == TRANSPORT_UDP) {

        add_destination_port(source, packet->dst_port);

        if (!source->port_scan_alerted &&
            source->port_count >= ANOMALY_PORT_SCAN_THRESHOLD) {

            if (append_alert(
                    engine, alerts, alert_capacity, &alert_count,
                    ANOMALY_PORT_SCAN,
                    ANOMALY_SEVERITY_HIGH,
                    packet->src_ip,
                    source->port_count,
                    timestamp_ms)) {
                source->port_scan_alerted = true;
            }
        }
    }

    /* Detect connections to many different destination IPs. */
    add_destination_ip(source, packet->dst_ip);

    if (!source->ip_scan_alerted &&
        source->destination_count >= ANOMALY_IP_SCAN_THRESHOLD) {

        if (append_alert(
                engine, alerts, alert_capacity, &alert_count,
                ANOMALY_IP_SCAN,
                ANOMALY_SEVERITY_HIGH,
                packet->src_ip,
                source->destination_count,
                timestamp_ms)) {
            source->ip_scan_alerted = true;
        }
    }

    /* Detect TCP SYN packets without the ACK flag. */
    if (packet->ip_protocol == 6 &&
        packet->transport == TRANSPORT_TCP &&
        (packet->tcp_flags & ANOMALY_TCP_FLAG_SYN) != 0 &&
        (packet->tcp_flags & ANOMALY_TCP_FLAG_ACK) == 0) {

        source->syn_count++;

        if (!source->syn_flood_alerted &&
            source->syn_count >= ANOMALY_SYN_FLOOD_THRESHOLD) {

            if (append_alert(
                    engine, alerts, alert_capacity, &alert_count,
                    ANOMALY_SYN_FLOOD,
                    ANOMALY_SEVERITY_HIGH,
                    packet->src_ip,
                    source->syn_count,
                    timestamp_ms)) {
                source->syn_flood_alerted = true;
            }
        }
    }

    return alert_count;
}

const char *anomaly_type_string(anomaly_type_t type)
{
    switch (type) {
        case ANOMALY_PORT_SCAN:
            return "Port scanning";

        case ANOMALY_SYN_FLOOD:
            return "SYN flood";

        case ANOMALY_IP_SCAN:
            return "IP scanning";

        case ANOMALY_TRAFFIC_SPIKE:
            return "Traffic spike";

        default:
            return "Unknown anomaly";
    }
}

const char *anomaly_severity_string(anomaly_severity_t severity)
{
    switch (severity) {
        case ANOMALY_SEVERITY_MEDIUM:
            return "MEDIUM";

        case ANOMALY_SEVERITY_HIGH:
            return "HIGH";

        default:
            return "UNKNOWN";
    }
}

void anomaly_engine_print_alert(const anomaly_alert_t *alert)
{
    if (alert == NULL) {
        return;
    }

    char source_ip[INET_ADDRSTRLEN] = "GLOBAL";

    if (alert->source_ip != 0) {
        struct in_addr address = {
            .s_addr = htonl(alert->source_ip)
        };

        if (inet_ntop(AF_INET, &address,
                      source_ip, sizeof(source_ip)) == NULL) {
            strcpy(source_ip, "UNKNOWN");
        }
    }

    printf(
        "\n[ANOMALY] [%s] %s | Source: %s | Events: %u\n",
        anomaly_severity_string(alert->severity),
        anomaly_type_string(alert->type),
        source_ip,
        alert->event_count
    );
}
