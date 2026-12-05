
#include "parser.h"

#include <string.h>

/* Ethernet constants */
#define ETHERNET_HEADER_SIZE 14U
#define ETHERTYPE_IPV4       0x0800U

/* IPv4 constants */
#define IPV4_MIN_HEADER_SIZE 20U
#define IPV4_VERSION         4U
#define IPV4_FRAGMENT_MASK   0x1FFFU
#define IPV4_MF_FLAG         0x2000U

/* Transport protocols */
#define IPPROTO_TCP_VALUE 6U
#define IPPROTO_UDP_VALUE 17U

#define TCP_MIN_HEADER_SIZE 20U
#define UDP_HEADER_SIZE      8U

/*
 * Read a 16-bit integer in network byte order.
 */
static uint16_t read_be16(const uint8_t *data)
{
    return (uint16_t)(
        ((uint16_t)data[0] << 8) |
        (uint16_t)data[1]
    );
}

/*
 * Read a 32-bit integer in network byte order.
 */
static uint32_t read_be32(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8)  |
           (uint32_t)data[3];
}

static parser_status_t parse_ipv4(
    const uint8_t *frame,
    size_t length,
    packet_info_t *result)
{
    const size_t offset = ETHERNET_HEADER_SIZE;

    if (length < offset + IPV4_MIN_HEADER_SIZE) {
        return PARSER_TRUNCATED;
    }

    const uint8_t *ip = frame + offset;

    uint8_t version = ip[0] >> 4;
    uint8_t ihl = (uint8_t)((ip[0] & 0x0FU) * 4U);

    if (version != IPV4_VERSION || ihl < IPV4_MIN_HEADER_SIZE) {
        return PARSER_MALFORMED;
    }

    if (length < offset + ihl) {
        return PARSER_TRUNCATED;
    }

    uint16_t total_length = read_be16(&ip[2]);

    if (total_length < ihl) {
        return PARSER_MALFORMED;
    }

    if ((size_t)total_length > length - offset) {
        return PARSER_TRUNCATED;
    }

    uint16_t fragment_field = read_be16(&ip[6]);

    result->ip_version = version;
    result->ip_header_length = ihl;
    result->ip_total_length = total_length;
    result->ttl = ip[8];
    result->ip_protocol = ip[9];

    result->src_ip = read_be32(&ip[12]);
    result->dst_ip = read_be32(&ip[16]);

    result->fragment_offset =
        fragment_field & IPV4_FRAGMENT_MASK;

    result->more_fragments =
        (fragment_field & IPV4_MF_FLAG) != 0;

    result->fragmented =
        result->more_fragments ||
        result->fragment_offset != 0;

    size_t ip_payload_length = total_length - ihl;
    size_t transport_offset = offset + ihl;

    /*
     * Transport headers may be incomplete in fragmented
     * datagrams. We leave transport decoding for later.
     */
    if (result->fragmented) {
        result->transport = TRANSPORT_NONE;
        result->payload_offset = transport_offset;
        result->payload_length = ip_payload_length;
        return PARSER_OK;
    }

    const uint8_t *transport = frame + transport_offset;

    if (result->ip_protocol == IPPROTO_TCP_VALUE) {

        if (ip_payload_length < TCP_MIN_HEADER_SIZE) {
            return PARSER_MALFORMED;
        }

        uint8_t tcp_header_length =
            (uint8_t)((transport[12] >> 4) * 4U);

        if (tcp_header_length < TCP_MIN_HEADER_SIZE ||
            tcp_header_length > ip_payload_length) {
            return PARSER_MALFORMED;
        }

        result->transport = TRANSPORT_TCP;

        result->src_port = read_be16(&transport[0]);
        result->dst_port = read_be16(&transport[2]);

        result->tcp_flags = transport[13];

        result->payload_offset =
            transport_offset + tcp_header_length;

        result->payload_length =
            ip_payload_length - tcp_header_length;

    } else if (result->ip_protocol == IPPROTO_UDP_VALUE) {

        if (ip_payload_length < UDP_HEADER_SIZE) {
            return PARSER_MALFORMED;
        }

        uint16_t udp_length = read_be16(&transport[4]);

        if (udp_length < UDP_HEADER_SIZE ||
            udp_length > ip_payload_length) {
            return PARSER_MALFORMED;
        }

        result->transport = TRANSPORT_UDP;

        result->src_port = read_be16(&transport[0]);
        result->dst_port = read_be16(&transport[2]);
        result->udp_length = udp_length;

        result->payload_offset =
            transport_offset + UDP_HEADER_SIZE;

        result->payload_length =
            udp_length - UDP_HEADER_SIZE;

    } else {
        result->transport = TRANSPORT_NONE;
        result->payload_offset = transport_offset;
        result->payload_length = ip_payload_length;
    }

    return PARSER_OK;
}

parser_status_t packet_parse(
    const uint8_t *frame,
    size_t length,
    packet_info_t *result)
{
    if (frame == NULL || result == NULL) {
        return PARSER_MALFORMED;
    }

    memset(result, 0, sizeof(*result));

    if (length < ETHERNET_HEADER_SIZE) {
        return PARSER_TRUNCATED;
    }

    memcpy(result->dst_mac, frame, 6);
    memcpy(result->src_mac, frame + 6, 6);

    result->ether_type = read_be16(&frame[12]);

    if (result->ether_type != ETHERTYPE_IPV4) {
        return PARSER_UNSUPPORTED_ETHERTYPE;
    }

    return parse_ipv4(frame, length, result);
}

const char *parser_status_string(parser_status_t status)
{
    switch (status) {
        case PARSER_OK:
            return "OK";

        case PARSER_TRUNCATED:
            return "Truncated packet";

        case PARSER_MALFORMED:
            return "Malformed packet";

        case PARSER_UNSUPPORTED_ETHERTYPE:
            return "Unsupported EtherType";

        case PARSER_UNSUPPORTED_PROTOCOL:
            return "Unsupported protocol";

        default:
            return "Unknown parser status";
    }
}
