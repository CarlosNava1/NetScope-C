#include "capture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NETSCOPE_VERSION "1.0.0"

static void print_banner(void)
{
    printf("====================================\n");
    printf("          NetScope-C v%s\n", NETSCOPE_VERSION);
    printf(" High-Performance Network Analyzer\n");
    printf("====================================\n\n");
}

static void print_help(const char *program)
{
    printf("NetScope-C - Network Analyzer\n\n");
    printf("Usage:\n");
    printf("  sudo %s [OPTIONS]\n\n", program);

    printf("Options:\n");
    printf("  -h, --help              Show this help\n");
    printf("  -v, --version           Show version\n");
    printf("  -i, --interface IFACE   Select network interface\n");
    printf("      --cli               Run in terminal mode\n\n");

    printf("Examples:\n");
    printf("  sudo %s\n", program);
    printf("  sudo %s --interface eth0\n", program);
    printf("  sudo %s -i eth0 --cli\n", program);
}

int main(int argc, char *argv[])
{
    const char *interface = "eth0";
    int cli_mode = 0;

    for (int i = 1; i < argc; i++) {

        if (strcmp(argv[i], "--help") == 0 ||
            strcmp(argv[i], "-h") == 0) {
            print_help(argv[0]);
            return EXIT_SUCCESS;
        }

        else if (strcmp(argv[i], "--version") == 0 ||
                 strcmp(argv[i], "-v") == 0) {
            printf("NetScope-C v%s\n", NETSCOPE_VERSION);
            return EXIT_SUCCESS;
        }

        else if (strcmp(argv[i], "--interface") == 0 ||
                 strcmp(argv[i], "-i") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr,
                        "[ERROR] Missing interface name.\n");
                return EXIT_FAILURE;
            }

            interface = argv[++i];
        }

        else if (strcmp(argv[i], "--cli") == 0) {
            cli_mode = 1;
        }

        else {
            fprintf(stderr,
                    "[ERROR] Unknown argument: %s\n",
                    argv[i]);

            fprintf(stderr,
                    "Use --help to see available options.\n");

            return EXIT_FAILURE;
        }
    }

    print_banner();

    printf("[INFO] Initializing NetScope-C...\n");
    printf("[INFO] Interface: %s\n", interface);
    printf("[INFO] Starting packet capture...\n\n");

    return capture_start(interface, cli_mode);
}
