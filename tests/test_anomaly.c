#include "anomaly.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_TRUE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAILED: %s (line %d)\n", \
                #condition, __LINE__); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static packet_info_t create_tcp_packet(
    uint32_t src_ip,
    uint32_t dst_ip,
    uint16_t dst_port,
    uint8_t flags
)
{
    packet_info_t packet;
    memset(&packet, 0, sizeof(packet));

    packet.ip_version = 4;
    packet.ip_protocol = 6;
    packet.src_ip = src_ip;
    packet.dst_ip = dst_ip;
    packet.transport = TRANSPORT_TCP;
    packet.src_port = 40000;
    packet.dst_port = dst_port;
    packet.tcp_flags = flags;

    return packet;
}

static void test_initialization(void)
{
    anomaly_engine_t engine;

    anomaly_engine_init(&engine);

    ASSERT_TRUE(!engine.initialized);
    ASSERT_TRUE(engine.total_alerts == 0);
    ASSERT_TRUE(engine.global_packet_count == 0);

    printf("[PASS] Initialization\n");
}

static void test_port_scan_detection(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    size_t count = 0;

    for (uint16_t port = 1;
         port <= ANOMALY_PORT_SCAN_THRESHOLD;
         port++) {

        packet_info_t packet = create_tcp_packet(
            0x0A000001,
            0x0A000002,
            port,
            ANOMALY_TCP_FLAG_SYN
        );

        count = anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        if (port < ANOMALY_PORT_SCAN_THRESHOLD) {
            ASSERT_TRUE(count == 0);
        }
    }

    ASSERT_TRUE(count == 1);
    ASSERT_TRUE(alerts[0].type == ANOMALY_PORT_SCAN);
    ASSERT_TRUE(alerts[0].severity == ANOMALY_SEVERITY_HIGH);
    ASSERT_TRUE(alerts[0].event_count ==
                ANOMALY_PORT_SCAN_THRESHOLD);

    printf("[PASS] Port scanning detection\n");
}

static void test_syn_flood_detection(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    size_t count = 0;

    for (uint32_t i = 1;
         i <= ANOMALY_SYN_FLOOD_THRESHOLD;
         i++) {

        packet_info_t packet = create_tcp_packet(
            0x0A000001,
            0x0A000002,
            443,
            ANOMALY_TCP_FLAG_SYN
        );

        count = anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        if (i < ANOMALY_SYN_FLOOD_THRESHOLD) {
            ASSERT_TRUE(count == 0);
        }
    }

    ASSERT_TRUE(count == 1);
    ASSERT_TRUE(alerts[0].type == ANOMALY_SYN_FLOOD);
    ASSERT_TRUE(alerts[0].event_count ==
                ANOMALY_SYN_FLOOD_THRESHOLD);

    printf("[PASS] SYN flood detection\n");
}

static void test_ip_scan_detection(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    size_t count = 0;

    for (uint32_t i = 1;
         i <= ANOMALY_IP_SCAN_THRESHOLD;
         i++) {

        packet_info_t packet = create_tcp_packet(
            0x0A000001,
            0x0A000000 + i,
            443,
            ANOMALY_TCP_FLAG_ACK
        );

        count = anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        if (i < ANOMALY_IP_SCAN_THRESHOLD) {
            ASSERT_TRUE(count == 0);
        }
    }

    ASSERT_TRUE(count == 1);
    ASSERT_TRUE(alerts[0].type == ANOMALY_IP_SCAN);
    ASSERT_TRUE(alerts[0].event_count ==
                ANOMALY_IP_SCAN_THRESHOLD);

    printf("[PASS] IP scanning detection\n");
}

static void test_traffic_spike_detection(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    packet_info_t packet;
    memset(&packet, 0, sizeof(packet));

    size_t count = 0;

    for (uint32_t i = 1;
         i <= ANOMALY_TRAFFIC_SPIKE_THRESHOLD;
         i++) {

        count = anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        if (i < ANOMALY_TRAFFIC_SPIKE_THRESHOLD) {
            ASSERT_TRUE(count == 0);
        }
    }

    ASSERT_TRUE(count == 1);
    ASSERT_TRUE(alerts[0].type == ANOMALY_TRAFFIC_SPIKE);
    ASSERT_TRUE(alerts[0].severity == ANOMALY_SEVERITY_MEDIUM);

    printf("[PASS] Traffic spike detection\n");
}

static void test_window_reset(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    for (uint16_t port = 1;
         port < ANOMALY_PORT_SCAN_THRESHOLD;
         port++) {

        packet_info_t packet = create_tcp_packet(
            0x0A000001,
            0x0A000002,
            port,
            ANOMALY_TCP_FLAG_ACK
        );

        anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );
    }

    packet_info_t packet = create_tcp_packet(
        0x0A000001,
        0x0A000002,
        100,
        ANOMALY_TCP_FLAG_ACK
    );

    size_t count = anomaly_engine_process(
        &engine, &packet, 11000, alerts,
        ANOMALY_MAX_ALERTS_PER_PACKET
    );

    ASSERT_TRUE(count == 0);

    printf("[PASS] Detection window reset\n");
}

static void test_syn_ack_not_counted(void)
{
    anomaly_engine_t engine;
    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    anomaly_engine_init(&engine);

    for (uint32_t i = 0; i < 150; i++) {
        packet_info_t packet = create_tcp_packet(
            0x0A000001,
            0x0A000002,
            443,
            ANOMALY_TCP_FLAG_SYN | ANOMALY_TCP_FLAG_ACK
        );

        size_t count = anomaly_engine_process(
            &engine, &packet, 1000, alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        ASSERT_TRUE(count == 0);
    }

    printf("[PASS] SYN-ACK excluded from SYN flood counter\n");
}

int main(void)
{
    printf("====================================\n");
    printf("      NetScope Anomaly Tests        \n");
    printf("====================================\n");

    test_initialization();
    test_port_scan_detection();
    test_syn_flood_detection();
    test_ip_scan_detection();
    test_traffic_spike_detection();
    test_window_reset();
    test_syn_ack_not_counted();

    printf("------------------------------------\n");
    printf("All anomaly tests passed.\n");

    return EXIT_SUCCESS;
}
