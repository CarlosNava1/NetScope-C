
#include "capture.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    const char *interface = "eth0";

    if (argc > 1) {
        interface = argv[1];
    }

    printf("====================================\n");
    printf("          NetScope-C v0.1           \n");
    printf(" High-Performance Network Analyzer  \n");
    printf("====================================\n\n");

    printf("[INFO] Initializing NetScope-C...\n");
    printf("[INFO] Interface: %s\n", interface);
    printf("[INFO] Starting packet capture...\n\n");

    return capture_start(interface);
}
