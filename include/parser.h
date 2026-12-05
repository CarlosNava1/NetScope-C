#ifndef NETSCOPE_PARSER_H
#define NETSCOPE_PARSER_H

#include <stddef.h>
#include <stdint.h>

#include "packet.h"

typedef enum {
    PARSER_OK = 0,
    PARSER_TRUNCATED,
    PARSER_MALFORMED,
    PARSER_UNSUPPORTED_ETHERTYPE,
    PARSER_UNSUPPORTED_PROTOCOL
} parser_status_t;

/*
 * Parse an Ethernet frame.
 *
 * frame: pointer to raw packet data
 * length: captured frame length
 * result: output packet structure
 *
 * Returns a parser_status_t.
 */
parser_status_t packet_parse(
    const uint8_t *frame,
    size_t length,
    packet_info_t *result
);

const char *parser_status_string(parser_status_t status);

#endif
