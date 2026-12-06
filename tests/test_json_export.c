#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json_export.h"

#define TEST_OUTPUT "test_json_export_output.json"

static void test_json_export(void)
{
    statistics_t stats = {0};
    flow_table_t flows = {0};

    anomaly_alert_t alerts[1] = {
        {
            .type = ANOMALY_PORT_SCAN,
            .severity = ANOMALY_SEVERITY_HIGH,
            .source_ip = 0xC0000201,
            .event_count = 20,
            .timestamp_ms = 123456
        }
    };

    stats.total_packets = 42;
    stats.tcp_packets = 30;
    stats.udp_packets = 12;
    stats.total_bytes = 4096;
    stats.tracked_ips = 1;

    stats.ip_stats[0].active = true;
    stats.ip_stats[0].ip_address = 0xC0000201;
    stats.ip_stats[0].packets_sent = 20;
    stats.ip_stats[0].packets_received = 22;
    stats.ip_stats[0].bytes_sent = 2048;
    stats.ip_stats[0].bytes_received = 2048;

    flows.entries[0].active = true;
    flows.entries[0].key.src_ip = 0xC0000201;
    flows.entries[0].key.dst_ip = 0xC6336402;
    flows.entries[0].key.src_port = 40000;
    flows.entries[0].key.dst_port = 443;
    flows.entries[0].key.protocol = 6;
    flows.entries[0].packets = 10;
    flows.entries[0].bytes = 1200;
    flows.entries[0].last_seen_ms = 987654;

    int result = json_export_report(
        TEST_OUTPUT,
        "eth\"0",
        &stats,
        &flows,
        alerts,
        1,
        50,
        49,
        1,
        1,
        0,
        0
    );

    assert(result == 0);

    FILE *file = fopen(TEST_OUTPUT, "r");
    assert(file != NULL);

    char content[16384];

    size_t bytes_read = fread(
        content,
        1,
        sizeof(content) - 1,
        file
    );

    content[bytes_read] = '\0';

    fclose(file);

    assert(strstr(content, "\"application\": \"NetScope-C\"") != NULL);
    assert(strstr(content, "\"interface\": \"eth\\\"0\"") != NULL);
    assert(strstr(content, "\"total_packets\": 42") != NULL);
    assert(strstr(content, "\"tcp_packets\": 30") != NULL);
    assert(strstr(content, "\"192.0.2.1\"") != NULL);
    assert(strstr(content, "\"198.51.100.2\"") != NULL);
    assert(strstr(content, "\"protocol\": \"TCP\"") != NULL);
    assert(strstr(content, "\"type\": \"PORT_SCAN\"") != NULL);
    assert(strstr(content, "\"severity\": \"HIGH\"") != NULL);

    assert(remove(TEST_OUTPUT) == 0);

    printf("PASS: JSON statistics export\n");
    printf("PASS: JSON flow export\n");
    printf("PASS: JSON anomaly alert export\n");
    printf("PASS: IPv4 formatting and string escaping\n");
}

int main(void)
{
    test_json_export();

    printf("\nAll JSON export tests passed.\n");

    return 0;
}
