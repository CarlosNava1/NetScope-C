#include "json_export.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static int write_json_string(FILE *file, const char *value)
{
    if (value == NULL) {
        return fprintf(file, "null") < 0 ? -1 : 0;
    }

    if (fputc('"', file) == EOF) {
        return -1;
    }

    for (const unsigned char *p = (const unsigned char *)value;
         *p != '\0'; p++) {

        switch (*p) {
            case '"':
                if (fputs("\\\"", file) == EOF) return -1;
                break;

            case '\\':
                if (fputs("\\\\", file) == EOF) return -1;
                break;

            case '\b':
                if (fputs("\\b", file) == EOF) return -1;
                break;

            case '\f':
                if (fputs("\\f", file) == EOF) return -1;
                break;

            case '\n':
                if (fputs("\\n", file) == EOF) return -1;
                break;

            case '\r':
                if (fputs("\\r", file) == EOF) return -1;
                break;

            case '\t':
                if (fputs("\\t", file) == EOF) return -1;
                break;

            default:
                if (*p < 0x20) {
                    if (fprintf(file, "\\u%04x", *p) < 0) {
                        return -1;
                    }
                } else {
                    if (fputc(*p, file) == EOF) return -1;
                }
        }
    }

    return fputc('"', file) == EOF ? -1 : 0;
}

static void format_ipv4(uint32_t ip, char output[INET_ADDRSTRLEN])
{
    struct in_addr address = {
        .s_addr = htonl(ip)
    };

    if (inet_ntop(AF_INET, &address, output, INET_ADDRSTRLEN) == NULL) {
        snprintf(output, INET_ADDRSTRLEN, "0.0.0.0");
    }
}

static const char *protocol_name(uint8_t protocol)
{
    switch (protocol) {
        case 6:  return "TCP";
        case 17: return "UDP";
        case 1:  return "ICMP";
        default: return "OTHER";
    }
}

static const char *anomaly_name(anomaly_type_t type)
{
    switch (type) {
        case ANOMALY_PORT_SCAN:
            return "PORT_SCAN";

        case ANOMALY_SYN_FLOOD:
            return "SYN_FLOOD";

        case ANOMALY_IP_SCAN:
            return "IP_SCAN";

        case ANOMALY_TRAFFIC_SPIKE:
            return "TRAFFIC_SPIKE";

        default:
            return "UNKNOWN";
    }
}

static const char *severity_name(anomaly_severity_t severity)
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
    uint64_t omitted_alerts)
{
    if (filename == NULL ||
        interface_name == NULL ||
        stats == NULL ||
        flows == NULL ||
        (alert_count > 0 && alerts == NULL)) {
        return -1;
    }

    FILE *file = fopen(filename, "w");

    if (file == NULL) {
        return -1;
    }

    fprintf(file, "{\n");
    fprintf(file, "  \"application\": \"NetScope-C\",\n");
    fprintf(file, "  \"version\": \"0.1.0\",\n");
    fprintf(file, "  \"interface\": ");

    if (write_json_string(file, interface_name) != 0) {
        goto write_error;
    }

    fprintf(file, ",\n");

    /* Capture summary */
    fprintf(file, "  \"capture\": {\n");
    fprintf(file, "    \"captured_packets\": %llu,\n",
            (unsigned long long)captured_packets);
    fprintf(file, "    \"processed_packets\": %llu,\n",
            (unsigned long long)processed_packets);
    fprintf(file, "    \"dropped_packets\": %llu,\n",
            (unsigned long long)dropped_packets);
    fprintf(file, "    \"total_alerts\": %llu,\n",
            (unsigned long long)total_alerts);
    fprintf(file, "    \"exported_alerts\": %zu,\n", alert_count);
    fprintf(file, "    \"omitted_alerts\": %llu,\n",
            (unsigned long long)omitted_alerts);
    fprintf(file, "    \"untracked_sources\": %llu\n",
            (unsigned long long)untracked_sources);
    fprintf(file, "  },\n");

    /* Global statistics */
    fprintf(file, "  \"statistics\": {\n");
    fprintf(file, "    \"total_packets\": %llu,\n",
            (unsigned long long)stats->total_packets);
    fprintf(file, "    \"tcp_packets\": %llu,\n",
            (unsigned long long)stats->tcp_packets);
    fprintf(file, "    \"udp_packets\": %llu,\n",
            (unsigned long long)stats->udp_packets);
    fprintf(file, "    \"icmp_packets\": %llu,\n",
            (unsigned long long)stats->icmp_packets);
    fprintf(file, "    \"arp_packets\": %llu,\n",
            (unsigned long long)stats->arp_packets);
    fprintf(file, "    \"other_packets\": %llu,\n",
            (unsigned long long)stats->other_packets);
    fprintf(file, "    \"total_bytes\": %llu,\n",
            (unsigned long long)stats->total_bytes);
    fprintf(file, "    \"tracked_ips\": %llu,\n",
            (unsigned long long)stats->tracked_ips);
    fprintf(file, "    \"untracked_packets\": %llu\n",
            (unsigned long long)stats->untracked_packets);
    fprintf(file, "  },\n");

    /* Top Talkers */
    fprintf(file, "  \"top_talkers\": [\n");

    int first = 1;

    for (size_t i = 0; i < TOP_TALKERS_CAPACITY; i++) {
        const ip_statistics_t *entry = &stats->ip_stats[i];

        if (!entry->active) {
            continue;
        }

        char ip[INET_ADDRSTRLEN];
        format_ipv4(entry->ip_address, ip);

        if (!first) {
            fprintf(file, ",\n");
        }

        fprintf(file, "    {\n");
        fprintf(file, "      \"ip\": \"%s\",\n", ip);
        fprintf(file, "      \"packets_sent\": %llu,\n",
                (unsigned long long)entry->packets_sent);
        fprintf(file, "      \"packets_received\": %llu,\n",
                (unsigned long long)entry->packets_received);
        fprintf(file, "      \"bytes_sent\": %llu,\n",
                (unsigned long long)entry->bytes_sent);
        fprintf(file, "      \"bytes_received\": %llu\n",
                (unsigned long long)entry->bytes_received);
        fprintf(file, "    }");

        first = 0;
    }

    fprintf(file, "\n  ],\n");

    /* Active network flows */
    fprintf(file, "  \"flows\": [\n");

    first = 1;

    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        const flow_entry_t *entry = &flows->entries[i];

        if (!entry->active) {
            continue;
        }

        char src_ip[INET_ADDRSTRLEN];
        char dst_ip[INET_ADDRSTRLEN];

        format_ipv4(entry->key.src_ip, src_ip);
        format_ipv4(entry->key.dst_ip, dst_ip);

        if (!first) {
            fprintf(file, ",\n");
        }

        fprintf(file, "    {\n");
        fprintf(file, "      \"source_ip\": \"%s\",\n", src_ip);
        fprintf(file, "      \"destination_ip\": \"%s\",\n", dst_ip);
        fprintf(file, "      \"source_port\": %u,\n",
                (unsigned int)entry->key.src_port);
        fprintf(file, "      \"destination_port\": %u,\n",
                (unsigned int)entry->key.dst_port);
        fprintf(file, "      \"protocol\": \"%s\",\n",
                protocol_name(entry->key.protocol));
        fprintf(file, "      \"protocol_number\": %u,\n",
                (unsigned int)entry->key.protocol);
        fprintf(file, "      \"packets\": %llu,\n",
                (unsigned long long)entry->packets);
        fprintf(file, "      \"bytes\": %llu,\n",
                (unsigned long long)entry->bytes);
        fprintf(file, "      \"last_seen_ms\": %llu\n",
                (unsigned long long)entry->last_seen_ms);
        fprintf(file, "    }");

        first = 0;
    }

    fprintf(file, "\n  ],\n");

    /* Anomaly alerts */
    fprintf(file, "  \"alerts\": [\n");

    for (size_t i = 0; i < alert_count; i++) {
        char source_ip[INET_ADDRSTRLEN];
        format_ipv4(alerts[i].source_ip, source_ip);

        if (i > 0) {
            fprintf(file, ",\n");
        }

        fprintf(file, "    {\n");
        fprintf(file, "      \"type\": \"%s\",\n",
                anomaly_name(alerts[i].type));
        fprintf(file, "      \"severity\": \"%s\",\n",
                severity_name(alerts[i].severity));
        fprintf(file, "      \"source_ip\": \"%s\",\n", source_ip);
        fprintf(file, "      \"event_count\": %u,\n",
                alerts[i].event_count);
        fprintf(file, "      \"timestamp_ms\": %llu\n",
                (unsigned long long)alerts[i].timestamp_ms);
        fprintf(file, "    }");
    }

    fprintf(file, "\n  ]\n");
    fprintf(file, "}\n");

    if (ferror(file)) {
        goto write_error;
    }

    if (fclose(file) != 0) {
        return -1;
    }

    return 0;

write_error:
    fclose(file);
    return -1;
}
