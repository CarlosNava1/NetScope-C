
#ifndef NETSCOPE_PACKET_H
#define NETSCOPE_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    TRANSPORT_NONE = 0,
    TRANSPORT_TCP,
    TRANSPORT_UDP
} transport_protocol_t;

typedef struct {
    /* Ethernet */
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint16_t ether_type;

    /* ARP */
    uint16_t arp_opcode;
    uint8_t arp_sender_mac[6];
    uint8_t arp_target_mac[6];
    uint32_t arp_sender_ip;
    uint32_t arp_target_ip;

    /* IPv4 */
    uint8_t ip_version;
    uint8_t ip_header_length;
    uint8_t ttl;
    uint8_t ip_protocol;
    uint16_t ip_total_length;

    uint32_t src_ip;
    uint32_t dst_ip;

    /* Fragmentation */
    bool fragmented;
    uint16_t fragment_offset;
    bool more_fragments;

    /* Transport layer */
    transport_protocol_t transport;
    uint16_t src_port;
    uint16_t dst_port;

    /* TCP */
    uint8_t tcp_flags;

    /* UDP */
    uint16_t udp_length;

    /* Payload */
    size_t payload_offset;
    size_t payload_length;

} packet_info_t;

#endif
