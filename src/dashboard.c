#include "dashboard.h"

#include <ncurses.h>
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHART_WIDTH 40

static void format_ip(uint32_t ip, char *buffer, size_t size)
{
    struct in_addr address = {
        .s_addr = htonl(ip)
    };

    if (inet_ntop(AF_INET, &address, buffer, size) == NULL) {
        snprintf(buffer, size, "Unknown");
    }
}

static void draw_header(const char *interface)
{
    int width = getmaxx(stdscr);

    attron(A_BOLD);
    mvprintw(0, 2, "NetScope-C | Network Analyzer");
    mvprintw(0, width - 24, "Interface: %.12s", interface);
    attroff(A_BOLD);

    mvhline(1, 0, ACS_HLINE, width);
}

static void draw_overview(const dashboard_data_t *data)
{
    int half = getmaxx(stdscr) / 2;

    mvprintw(3, 2, "TRAFFIC OVERVIEW");

    mvprintw(4, 2, "Packets captured : %" PRIu64,
             data->captured_packets);
    mvprintw(5, 2, "Packets processed: %" PRIu64,
             data->processed_packets);
    mvprintw(6, 2, "Packets dropped  : %" PRIu64,
             data->dropped_packets);
    mvprintw(7, 2, "Active flows     : %" PRIu64,
             data->active_flows);
    mvprintw(8, 2, "Ring buffer      : %zu/%zu packets",
             data->buffer_queued, data->buffer_capacity);

    mvprintw(4, half, "Packet rate : %.2f packets/s",
             data->packets_per_second);
    mvprintw(5, half, "Throughput  : %.3f Mbps",
             data->throughput_mbps);
    mvprintw(6, half, "Runtime     : %.1f seconds",
             data->elapsed_seconds);
    mvprintw(7, half, "Alerts      : %" PRIu64,
             data->total_alerts);
    mvprintw(8, half, "Drop rate   : %.2f%%",
             data->drop_percentage);
}

static void draw_protocols(const statistics_t *stats)
{
    mvprintw(10, 2, "PROTOCOL DISTRIBUTION");
    mvprintw(11, 2, "TCP  : %" PRIu64, stats->tcp_packets);
    mvprintw(12, 2, "UDP  : %" PRIu64, stats->udp_packets);
    mvprintw(13, 2, "ICMP : %" PRIu64, stats->icmp_packets);
    mvprintw(14, 2, "ARP  : %" PRIu64, stats->arp_packets);
    mvprintw(15, 2, "Other: %" PRIu64, stats->other_packets);
    mvprintw(16, 2, "Total: %" PRIu64, stats->total_packets);
}

static uint64_t ip_bytes(const ip_statistics_t *entry)
{
    return entry->bytes_sent + entry->bytes_received;
}

static void draw_top_talkers(const statistics_t *stats)
{
    const ip_statistics_t *top[5] = {0};

    int column = getmaxx(stdscr) / 2;

    mvprintw(10, column, "TOP TALKERS");
    mvprintw(11, column, "%-16s %10s %10s",
             "IP ADDRESS", "SENT", "RECEIVED");

    for (size_t i = 0; i < TOP_TALKERS_CAPACITY; i++) {
        const ip_statistics_t *candidate = &stats->ip_stats[i];

        if (!candidate->active) {
            continue;
        }

        for (size_t j = 0; j < 5; j++) {
            if (top[j] == NULL ||
                ip_bytes(candidate) > ip_bytes(top[j])) {

                for (size_t k = 4; k > j; k--) {
                    top[k] = top[k - 1];
                }

                top[j] = candidate;
                break;
            }
        }
    }

    for (size_t i = 0; i < 5; i++) {
        if (top[i] == NULL) {
            break;
        }

        char ip[INET_ADDRSTRLEN];
        format_ip(top[i]->ip_address, ip, sizeof(ip));

        mvprintw(12 + (int)i, column,
                 "%-16s %10" PRIu64 " %10" PRIu64,
                 ip,
                 top[i]->bytes_sent,
                 top[i]->bytes_received);
    }
}

static void draw_flows(const dashboard_data_t *data)
{
    mvprintw(19, 2, "ACTIVE FLOWS");

    mvprintw(20, 2,
             "PROTO SOURCE:PORT -> DESTINATION:PORT  PACKETS     BYTES    AGE");

    for (size_t i = 0; i < data->flow_count; i++) {
        const flow_entry_t *flow = &data->flows[i];

        char src[INET_ADDRSTRLEN];
        char dst[INET_ADDRSTRLEN];

        format_ip(flow->key.src_ip, src, sizeof(src));
        format_ip(flow->key.dst_ip, dst, sizeof(dst));

        const char *protocol =
            flow->key.protocol == 6 ? "TCP" :
            flow->key.protocol == 17 ? "UDP" : "OTHER";

        uint64_t duration_ms =
            flow->last_seen_ms >= flow->first_seen_ms
            ? flow->last_seen_ms - flow->first_seen_ms
            : 0;

        double duration_seconds = (double)duration_ms / 1000.0;

        mvprintw(21 + (int)i, 2,
                 "%-4s %-15s:%-5u > %-15s:%-5u %6" PRIu64
                 " %8" PRIu64 " %5.1fs",
                 protocol,
                 src,
                 (unsigned int)flow->key.src_port,
                 dst,
                 (unsigned int)flow->key.dst_port,
                 flow->packets,
                 flow->bytes,
                 duration_seconds);
    }

    if (data->flow_count == 0) {
        mvprintw(21, 2, "No active TCP/UDP flows");
    }
}

static void draw_alerts(const dashboard_data_t *data)
{
    int column = getmaxx(stdscr) / 2;

    mvprintw(19, column, "RECENT ALERTS");

    for (size_t i = 0; i < data->alert_count; i++) {
        const anomaly_alert_t *alert = &data->alerts[i];

        char ip[INET_ADDRSTRLEN];
        format_ip(alert->source_ip, ip, sizeof(ip));

        mvprintw(20 + (int)i, column,
                 "%-12s %-6s %s (%u)",
                 anomaly_type_string(alert->type),
                 anomaly_severity_string(alert->severity),
                 ip,
                 alert->event_count);
    }

    if (data->alert_count == 0) {
        mvprintw(20, column, "No security alerts detected");
    }
}

static void draw_traffic_history(const dashboard_data_t *data)
{
    static const char bars[] = " .:-=+*#%@";

    mvprintw(28, 2, "TRAFFIC HISTORY (packets/s)");

    double maximum = 1.0;

    for (size_t i = 0; i < data->traffic_history_count; i++) {
        if (data->traffic_history[i] > maximum) {
            maximum = data->traffic_history[i];
        }
    }

    mvprintw(29, 2, "0");

    for (size_t i = 0; i < data->traffic_history_count; i++) {
        double value = data->traffic_history[i];

        int level = (int)(value / maximum * 9.0);

        if (level < 0) {
            level = 0;
        }

        if (level > 9) {
            level = 9;
        }

        mvaddch(29, 4 + (int)i, bars[level]);
    }

    mvprintw(30, 2, "Max: %.2f packets/s", maximum);
}

int dashboard_init(void)
{
    if (initscr() == NULL) {
        return -1;
    }

    cbreak();
    noecho();
    curs_set(0);
    keypad(stdscr, TRUE);
    nodelay(stdscr, TRUE);

    return 0;
}

void dashboard_render(
    const dashboard_data_t *data,
    const char *interface
)
{
    if (data == NULL || interface == NULL) {
        return;
    }

    erase();

    draw_header(interface);
    draw_overview(data);
    draw_protocols(&data->statistics);
    draw_top_talkers(&data->statistics);
    draw_flows(data);
    draw_alerts(data);
    draw_traffic_history(data);

    mvhline(32, 0, ACS_HLINE, getmaxx(stdscr));
    mvprintw(33, 2, "Press Q to quit | Ctrl+C also works");

    refresh();
}

bool dashboard_should_quit(void)
{
    int key = getch();
    return key == 'q' || key == 'Q';
}

void dashboard_end(void)
{
    endwin();
}
