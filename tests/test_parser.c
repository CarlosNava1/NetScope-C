
#include "parser.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void create_udp_frame(uint8_t *frame)
{
    memset(frame, 0, 42);

    /* Ethernet destination MAC */
    uint8_t dst_mac[6] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    /* Ethernet source MAC */
    uint8_t src_mac[6] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);

    /* EtherType: IPv4 */
    frame[12] = 0x08;
    frame[13] = 0x00;

    /* IPv4 header */
    frame[14] = 0x45;
    frame[15] = 0x00;

    /* Total length: 28 bytes */
    frame[16] = 0x00;
    frame[17] = 0x1C;

    /* TTL */
    frame[22] = 64;

    /* Protocol: UDP */
    frame[23] = 17;

    /* Source IP: 192.168.1.10 */
    frame[26] = 192;
    frame[27] = 168;
    frame[28] = 1;
    frame[29] = 10;

    /* Destination IP: 8.8.8.8 */
    frame[30] = 8;
    frame[31] = 8;
    frame[32] = 8;
    frame[33] = 8;

    /* UDP header */
    frame[34] = 0x30;
    frame[35] = 0x39;  /* Source port: 12345 */

    frame[36] = 0x00;
    frame[37] = 0x35;  /* Destination port: 53 */

    frame[38] = 0x00;
    frame[39] = 0x08;  /* UDP length: 8 */

    /* UDP checksum remains zero */
}

static void test_valid_udp_packet(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_udp_frame(frame);

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_OK);
    assert(packet.ether_type == 0x0800);
    assert(packet.ip_version == 4);
    assert(packet.ttl == 64);

    assert(packet.src_ip == 0xC0A8010A);
    assert(packet.dst_ip == 0x08080808);

    assert(packet.transport == TRANSPORT_UDP);
    assert(packet.src_port == 12345);
    assert(packet.dst_port == 53);

    assert(packet.udp_length == 8);
    assert(packet.payload_length == 0);

    printf("[PASS] Valid UDP packet\n");
}

static void test_truncated_packet(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_udp_frame(frame);

    parser_status_t status =
        packet_parse(frame, 41, &packet);

    assert(status == PARSER_TRUNCATED);

    printf("[PASS] Truncated packet\n");
}

static void test_unsupported_ethertype(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_udp_frame(frame);

    frame[12] = 0x86;
    frame[13] = 0xDD;

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_UNSUPPORTED_ETHERTYPE);

    printf("[PASS] Unsupported EtherType\n");
}

static void test_malformed_ipv4(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_udp_frame(frame);

    /* Invalid IPv4 header length */
    frame[14] = 0x44;

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_MALFORMED);

    printf("[PASS] Malformed IPv4 header\n");
}

int main(void)
{
    printf("\n=== NetScope-C Parser Tests ===\n\n");

    test_valid_udp_packet();
    test_truncated_packet();
    test_unsupported_ethertype();
    test_malformed_ipv4();

    printf("\nAll parser tests passed!\n");

    return 0;
}

