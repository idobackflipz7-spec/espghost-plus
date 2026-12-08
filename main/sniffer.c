#include <string.h>
#include "sniffer.h"
#include "wifi_mgr.h"
#include "pcap.h"
#include "esp_wifi.h"
#include "app_log.h"

static const char *TAG = "sniffer";
static sniff_filter_t s_filter = SNIFF_ALL;
static volatile bool s_run = false;

static inline uint16_t frame_ctrl(const uint8_t *p) { return p[0] | ((uint16_t)p[1] << 8); }
static inline uint8_t frame_type(uint16_t fc) { return (fc >> 2) & 0x3; }
static inline uint8_t frame_subtype(uint16_t fc) { return (fc >> 4) & 0xf; }

static bool is_eapol(const uint8_t *payload, uint16_t len)
{
    // Heuristic: look for LLC SNAP 88:8e in data frames (QoS/non-QoS)
    // This is simplified; capture.c does stricter parsing.
    if (len < 8) return false;
    for (int i = 24; i + 2 < (int)len && i < 40; i++) {
        if (payload[i] == 0x88 && payload[i+1] == 0x8e) return true;
    }
    return false;
}

static void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!s_run) return;
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const uint8_t *p = pkt->payload;
    uint16_t len = pkt->rx_ctrl.sig_len;
    uint16_t fc = frame_ctrl(p);
    uint8_t ftype = frame_type(fc);
    bool mgmt = ftype == 0;
    bool data = ftype == 2;
    bool eapol = data && is_eapol(p, len);

    if ((s_filter & SNIFF_EAPOL) && !eapol) {
        if (!((s_filter & SNIFF_MGMT) && mgmt) && !((s_filter & SNIFF_DATA) && data)) return;
    } else {
        bool match = ((s_filter & SNIFF_MGMT) && mgmt) || ((s_filter & SNIFF_DATA) && data) || ((s_filter & SNIFF_EAPOL) && eapol);
        if (!match) return;
    }

    if (pcap_is_open()) pcap_write_packet(p, len, pkt->rx_ctrl.rssi);

    // light logging for interesting frames
    if (eapol) ESP_LOGI(TAG, "EAPOL len=%u rssi=%d ch=%d", len, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
}

static esp_err_t sniffer_start_internal(uint8_t channel, sniff_filter_t filter, pcap_sink_t sink, int fd)
{
    if (s_run) sniffer_stop();
    s_filter = filter;
    if (sink == PCAP_SINK_SOCKET) {
        esp_err_t perr = pcap_open_socket(fd);
        if (perr != ESP_OK) { app_log("sniff: pcap socket open failed (%s)", esp_err_to_name(perr)); return perr; }
        strncpy(app_state_get()->pcap_file, "(tcp)", sizeof(app_state_get()->pcap_file)-1);
        app_state_get()->pcap_packets = 0;
    } else if (sink == PCAP_SINK_FILE) {
        char path[64];
        snprintf(path, sizeof(path), CAPTURE_DIR "/sniff_%u.pcap", (unsigned)esp_log_timestamp());
        esp_err_t perr = pcap_open(path);
        if (perr != ESP_OK) {
            app_log("sniff: pcap open failed (%s) - clear old PCAPs", esp_err_to_name(perr));
            return perr;
        }
        strncpy(app_state_get()->pcap_file, path, sizeof(app_state_get()->pcap_file)-1);
        app_state_get()->pcap_packets = 0;
        app_log("sniff: pcap %s", path);
    }
    wifi_mgr_set_channel(channel);
    s_run = true;
    app_state_get()->sniffing = true;
    app_state_get()->mode = MODE_SNIFFER;
    app_log("sniff: started ch=%u filter=%u sink=%d", channel, (unsigned)filter, (int)sink);
    ESP_LOGI(TAG, "sniffer start ch=%u filter=%u sink=%d", channel, (unsigned)filter, (int)sink);
    esp_err_t err = wifi_mgr_start_promisc(sniffer_cb);
    if (err != ESP_OK) {
        app_log("sniff: promisc start failed: %s", esp_err_to_name(err));
        sniffer_stop();
        return err;
    }
    return ESP_OK;
}

esp_err_t sniffer_start(uint8_t channel, sniff_filter_t filter, bool write_pcap)
{
    return sniffer_start_internal(channel, filter, write_pcap ? PCAP_SINK_FILE : PCAP_SINK_NONE, -1);
}

esp_err_t sniffer_start_socket(int fd, uint8_t channel, sniff_filter_t filter)
{
    return sniffer_start_internal(channel, filter, PCAP_SINK_SOCKET, fd);
}

esp_err_t sniffer_stop(void)
{
    s_run = false;
    wifi_mgr_stop_promisc();
    uint32_t pkts = app_state_get()->pcap_packets;
    uint32_t drops = pcap_dropped();
    pcap_close();
    app_state_get()->sniffing = false;
    if (app_state_get()->mode == MODE_SNIFFER) app_state_get()->mode = MODE_IDLE;
    app_log("sniff: stopped pkts=%u drops=%u file=%s", (unsigned)pkts, (unsigned)drops, app_state_get()->pcap_file);
    ESP_LOGI(TAG, "sniffer stopped, packets=%u drops=%u", (unsigned)pkts, (unsigned)drops);
    return ESP_OK;
}
