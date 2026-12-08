#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "pcap_stream.h"
#include "capture.h"
#include "sniffer.h"
#include "pcap.h"
#include "app_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

/*
 * TCP PCAP streaming: a client connects to PCAP_TCP_PORT, sends one ASCII
 * command line, and the device streams a live .pcap (global header + records)
 * back over the socket. Nothing is written to flash, so capture length is not
 * limited by SPIFFS and the radio is never blocked by flash I/O.
 *
 *   capture <target|BSSID> <ch|-> <max_packets> <max_seconds>
 *   sniff   <ch> <all|mgmt|data|eapol> <max_packets> <max_seconds>
 *
 * <max_packets>/<max_seconds> of 0 means "no limit". <ch|-> of '-' uses the
 * currently selected target's channel.
 */
static const char *TAG = "pcap_tcp";
#define MAX_LINE 160
#define STREAM_TASK_STACK 4096

static int read_line(int fd, char *out, int max)
{
    int n = 0;
    for (;;) {
        char c;
        int r = recv(fd, &c, 1, 0);
        if (r == 1) {
            if (c == '\n') { out[n] = 0; return n; }
            if (c != '\r' && n < max - 1) out[n++] = c;
        } else if (r == 0) {
            out[n] = 0;
            return n > 0 ? n : -1;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                out[n] = 0;
                return n > 0 ? n : -1;
            }
            return -1;
        }
    }
}

static void err_line(int fd, const char *reason)
{
    /* Only sent before any pcap bytes, so the client can spot a bad start. */
    char b[128];
    int n = snprintf(b, sizeof(b), "ERR %s\n", reason);
    send(fd, b, (size_t)n, 0);
}

static void handle_client(int fd)
{
    struct timeval tv = { .tv_sec = 15, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char line[MAX_LINE];
    if (read_line(fd, line, sizeof(line)) <= 0) return;

    char *save = NULL;
    char *cmd = strtok_r(line, " \t", &save);
    if (!cmd) return;

    app_state_t *st = app_state_get();
    uint8_t bssid[6] = {0};
    bool have_bssid = false;
    uint8_t ch = 0;
    int max_pkts = 0, max_sec = 0;
    bool is_capture = false;
    sniff_filter_t filter = SNIFF_ALL;

    if (!strcmp(cmd, "capture")) {
        is_capture = true;
        char *bt = strtok_r(NULL, " \t", &save);
        char *ct = strtok_r(NULL, " \t", &save);
        char *pt = strtok_r(NULL, " \t", &save);
        char *stt = strtok_r(NULL, " \t", &save);
        if (!bt) { err_line(fd, "need bssid|target"); return; }

        if (!strcmp(bt, "target") || !strcmp(bt, "-")) {
            if (!st->has_target) { err_line(fd, "no target selected"); return; }
            memcpy(bssid, st->target_bssid, 6);
            have_bssid = true;
            ch = st->channel;
        } else if (str_to_bssid(bt, bssid)) {
            have_bssid = true;
            ch = st->channel;
        } else {
            err_line(fd, "bad bssid");
            return;
        }
        if (ct && strcmp(ct, "-") != 0) ch = (uint8_t)atoi(ct);
        if (pt) max_pkts = atoi(pt);
        if (stt) max_sec = atoi(stt);
        if (ch == 0) ch = 1;
    } else if (!strcmp(cmd, "sniff")) {
        char *ct = strtok_r(NULL, " \t", &save);
        char *ft = strtok_r(NULL, " \t", &save);
        char *pt = strtok_r(NULL, " \t", &save);
        char *stt = strtok_r(NULL, " \t", &save);
        if (ct) ch = (uint8_t)atoi(ct);
        if (ch == 0) ch = st->channel ? st->channel : 1;
        if (ft) {
            if (!strcmp(ft, "mgmt")) filter = SNIFF_MGMT;
            else if (!strcmp(ft, "data")) filter = SNIFF_DATA;
            else if (!strcmp(ft, "eapol")) filter = SNIFF_EAPOL;
        }
        if (pt) max_pkts = atoi(pt);
        if (stt) max_sec = atoi(stt);
    } else {
        err_line(fd, "unknown command");
        return;
    }

    if (st->capturing || st->sniffing || st->active) {
        err_line(fd, "busy");
        return;
    }

    /* Writer must never block: switch the socket to non-blocking for streaming. */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    esp_err_t err;
    if (is_capture) {
        app_log("stream: tcp capture ch=%u bssid=%s max_pkts=%d max_sec=%d",
                ch, have_bssid ? "set" : "-", max_pkts, max_sec);
        err = capture_start_socket(fd, have_bssid ? bssid : NULL, ch);
    } else {
        app_log("stream: tcp sniff ch=%u filter=%u max_pkts=%d max_sec=%d", ch, (unsigned)filter, max_pkts, max_sec);
        err = sniffer_start_socket(fd, ch, filter);
    }
    if (err != ESP_OK) {
        if (fl >= 0) fcntl(fd, F_SETFL, fl);
        err_line(fd, esp_err_to_name(err));
        return;
    }

    int elapsed_ms = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(200));
        elapsed_ms += 200;

        if (pcap_sink_failed()) break;
        if (is_capture && !app_state_get()->capturing) break;
        if (!is_capture && !app_state_get()->sniffing) break;

        uint32_t pkts = app_state_get()->pcap_packets;
        if (max_pkts > 0 && (int)pkts >= max_pkts) break;
        if (max_sec > 0 && elapsed_ms >= max_sec * 1000) break;

        /* detect client disconnect early (socket is non-blocking) */
        char tmp;
        int r = recv(fd, &tmp, 1, MSG_PEEK);
        if (r == 0) break;
    }

    if (is_capture) capture_stop();
    else sniffer_stop();
    app_log("stream: tcp done pkts=%u drops=%u", (unsigned)app_state_get()->pcap_packets, (unsigned)pcap_dropped());
}

static void pcap_stream_task(void *arg)
{
    (void)arg;
    for (;;) {
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        if (ls < 0) { vTaskDelay(pdMS_TO_TICKS(1000)); continue; }
        int opt = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        a.sin_port = htons(PCAP_TCP_PORT);
        if (bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 2) < 0) {
            ESP_LOGE(TAG, "listen on %d failed: errno=%d", PCAP_TCP_PORT, errno);
            close(ls);
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        app_log("stream: tcp pcap server on port %d", PCAP_TCP_PORT);
        ESP_LOGI(TAG, "tcp pcap stream listening on %d", PCAP_TCP_PORT);
        for (;;) {
            struct sockaddr_in c;
            socklen_t cl = sizeof(c);
            int fd = accept(ls, (struct sockaddr *)&c, &cl);
            if (fd < 0) { vTaskDelay(pdMS_TO_TICKS(100)); continue; }
            handle_client(fd);
            close(fd);
        }
    }
}

esp_err_t pcap_stream_start(void)
{
    if (xTaskCreate(pcap_stream_task, "pcap_tcp", STREAM_TASK_STACK, NULL, 5, NULL) != pdPASS)
        return ESP_ERR_NO_MEM;
    return ESP_OK;
}
