
#include "capture.h"

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>

static unsigned long packet_count = 0;

static void packet_handler(
    unsigned char *user_data,
    const struct pcap_pkthdr *header,
    const unsigned char *packet
) {
    (void)user_data;
    (void)packet;

    packet_count++;

    printf(
        "[PACKET %lu] Captured: %u bytes | Original: %u bytes\n",
        packet_count,
        header->caplen,
        header->len
    );
}

int capture_start(const char *interface) {
    char error_buffer[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        interface,
        BUFSIZ,
        1,
        1000,
        error_buffer
    );

    if (handle == NULL) {
        fprintf(stderr, "Capture error: %s\n", error_buffer);
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Unsupported link-layer type\n");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    printf("NetScope-C listening on %s...\n", interface);
    printf("Press Ctrl+C to stop.\n\n");

    int result = pcap_loop(handle, 0, packet_handler, NULL);

    if (result == -1) {
        fprintf(stderr, "Capture error: %s\n", pcap_geterr(handle));
    }

    pcap_close(handle);

    return result == -1 ? EXIT_FAILURE : EXIT_SUCCESS;
}
