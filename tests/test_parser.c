
#include "parser.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void create_udp_frame(uint8_t *frame)
{
    memset(frame, 0, 42);

    uint8_t dst_mac[6] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    uint8_t src_mac[6] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);

    frame[12] = 0x08;
    frame[13] = 0x00;

    frame[14] = 0x45;

    frame[16] = 0x00;
    frame[17] = 0x1C;

    frame[22] = 64;
    frame[23] = 17;

    frame[26] = 192;
    frame[27] = 168;
    frame[28] = 1;
    frame[29] = 10;

    frame[30] = 8;
    frame[31] = 8;
    frame[32] = 8;
    frame[33] = 8;

    frame[34] = 0x30;
    frame[35] = 0x39;

    frame[36] = 0x00;
    frame[37] = 0x35;

    frame[38] = 0x00;
    frame[39] = 0x08;
}

static void create_arp_frame(uint8_t *frame, uint16_t opcode)
{
    memset(frame, 0, 42);

    /* Ethernet header */
    uint8_t dst_mac[6] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };

    uint8_t src_mac[6] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);

    /* EtherType: ARP */
    frame[12] = 0x08;
    frame[13] = 0x06;

    /* ARP hardware type: Ethernet */
    frame[14] = 0x00;
    frame[15] = 0x01;

    /* ARP protocol type: IPv4 */
    frame[16] = 0x08;
    frame[17] = 0x00;

    /* Hardware and protocol address lengths */
    frame[18] = 6;
    frame[19] = 4;

    /* ARP opcode */
    frame[20] = (uint8_t)(opcode >> 8);
    frame[21] = (uint8_t)(opcode & 0xFF);

    /* Sender MAC */
    uint8_t sender_mac[6] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    memcpy(frame + 22, sender_mac, 6);

    /* Sender IP: 192.168.1.10 */
    frame[28] = 192;
    frame[29] = 168;
    frame[30] = 1;
    frame[31] = 10;

    /* Target MAC */
    if (opcode == 2) {
        uint8_t target_mac[6] = {
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
        };

        memcpy(frame + 32, target_mac, 6);
    }

    /* Target IP: 192.168.1.1 */
    frame[38] = 192;
    frame[39] = 168;
    frame[40] = 1;
    frame[41] = 1;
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

    frame[14] = 0x44;

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_MALFORMED);

    printf("[PASS] Malformed IPv4 header\n");
}

static void test_valid_arp_request(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_arp_frame(frame, 1);

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_OK);
    assert(packet.ether_type == 0x0806);
    assert(packet.arp_opcode == 1);

    assert(packet.arp_sender_ip == 0xC0A8010A);
    assert(packet.arp_target_ip == 0xC0A80101);

    assert(packet.arp_sender_mac[0] == 0x11);
    assert(packet.arp_sender_mac[5] == 0x66);

    printf("[PASS] Valid ARP request\n");
}

static void test_valid_arp_reply(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_arp_frame(frame, 2);

    parser_status_t status =
        packet_parse(frame, sizeof(frame), &packet);

    assert(status == PARSER_OK);
    assert(packet.ether_type == 0x0806);
    assert(packet.arp_opcode == 2);

    assert(packet.arp_sender_ip == 0xC0A8010A);
    assert(packet.arp_target_ip == 0xC0A80101);

    assert(packet.arp_target_mac[0] == 0xAA);
    assert(packet.arp_target_mac[5] == 0xFF);

    printf("[PASS] Valid ARP reply\n");
}

static void test_truncated_arp_packet(void)
{
    uint8_t frame[42];
    packet_info_t packet;

    create_arp_frame(frame, 1);

    parser_status_t status =
        packet_parse(frame, 41, &packet);

    assert(status == PARSER_TRUNCATED);

    printf("[PASS] Truncated ARP packet\n");
}

int main(void)
{
    printf("\n=== NetScope-C Parser Tests ===\n\n");

    test_valid_udp_packet();
    test_truncated_packet();
    test_unsupported_ethertype();
    test_malformed_ipv4();

    test_valid_arp_request();
    test_valid_arp_reply();
    test_truncated_arp_packet();

    printf("\nAll parser tests passed!\n");

    return 0;
}
