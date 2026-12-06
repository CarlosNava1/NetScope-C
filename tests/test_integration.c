#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "anomaly.h"
#include "parser.h"

#define ETHERNET_HEADER_SIZE 14U
#define IPV4_HEADER_SIZE 20U
#define TCP_HEADER_SIZE 20U
#define FRAME_SIZE (ETHERNET_HEADER_SIZE + IPV4_HEADER_SIZE + TCP_HEADER_SIZE)

static void write_be16(uint8_t *buffer, uint16_t value)
{
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)(value & 0xFF);
}

static void create_tcp_syn_frame(
    uint8_t *frame,
    uint16_t destination_port
)
{
    memset(frame, 0, FRAME_SIZE);

    /* Ethernet header */
    const uint8_t destination_mac[6] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    const uint8_t source_mac[6] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    memcpy(frame, destination_mac, 6);
    memcpy(frame + 6, source_mac, 6);
    write_be16(frame + 12, 0x0800); /* IPv4 */

    /* IPv4 header */
    uint8_t *ip = frame + ETHERNET_HEADER_SIZE;

    ip[0] = 0x45; /* IPv4, 20-byte header */
    ip[1] = 0x00;
    write_be16(ip + 2, IPV4_HEADER_SIZE + TCP_HEADER_SIZE);
    write_be16(ip + 4, 1);
    write_be16(ip + 6, 0x4000); /* Don't fragment */
    ip[8] = 64;                 /* TTL */
    ip[9] = 6;                  /* TCP */

    /* Source: 192.0.2.10 */
    ip[12] = 192;
    ip[13] = 0;
    ip[14] = 2;
    ip[15] = 10;

    /* Destination: 198.51.100.20 */
    ip[16] = 198;
    ip[17] = 51;
    ip[18] = 100;
    ip[19] = 20;

    /* TCP header */
    uint8_t *tcp = ip + IPV4_HEADER_SIZE;

    write_be16(tcp, 40000);          /* Source port */
    write_be16(tcp + 2, destination_port);
    tcp[12] = 0x50;                 /* 20-byte TCP header */
    tcp[13] = ANOMALY_TCP_FLAG_SYN; /* SYN */
    write_be16(tcp + 14, 65535);    /* Window size */
}

static void test_packet_parser_to_anomaly_engine(void)
{
    anomaly_engine_t engine;
    anomaly_engine_init(&engine);

    uint8_t frame[FRAME_SIZE];
    packet_info_t packet;

    anomaly_alert_t alerts[ANOMALY_MAX_ALERTS_PER_PACKET];

    bool detected_port_scan = false;

    for (uint16_t i = 0; i < ANOMALY_PORT_SCAN_THRESHOLD; i++) {
        uint16_t destination_port = (uint16_t)(1000 + i);

        create_tcp_syn_frame(frame, destination_port);

        parser_status_t status = packet_parse(
            frame,
            sizeof(frame),
            &packet
        );

        assert(status == PARSER_OK);
        assert(packet.ip_version == 4);
        assert(packet.transport == TRANSPORT_TCP);
        assert(packet.dst_port == destination_port);
        assert(packet.tcp_flags == ANOMALY_TCP_FLAG_SYN);

        size_t alert_count = anomaly_engine_process(
            &engine,
            &packet,
            1000U + ((uint64_t)i * 100U),
            alerts,
            ANOMALY_MAX_ALERTS_PER_PACKET
        );

        if (alert_count > 0) {
            for (size_t j = 0; j < alert_count; j++) {
                if (alerts[j].type == ANOMALY_PORT_SCAN) {
                    detected_port_scan = true;
                }
            }
        }
    }

    assert(detected_port_scan);
    assert(engine.total_alerts >= 1);

    printf("PASS: Ethernet -> IPv4/TCP parser -> anomaly detection\n");
    printf("PASS: Port scan detected after %u distinct destination ports\n",
           ANOMALY_PORT_SCAN_THRESHOLD);
}

int main(void)
{
    test_packet_parser_to_anomaly_engine();

    printf("\nAll integration tests passed.\n");

    return 0;
}
