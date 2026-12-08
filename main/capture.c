#include <string.h>
#include "capture.h"
#include "wifi_mgr.h"
#include "pcap.h"
#include "esp_wifi.h"
#include "app_log.h"

static const char *TAG = "capture";
static uint8_t s_bssid[6];
static bool s_has_bssid = false;
static volatile bool s_run = false;

static inline uint16_t u16(const uint8_t *p){ return p[0] | ((uint16_t)p[1]<<8); }
static inline bool is_bcast(const uint8_t *m){ return m[0]==0xff&&m[1]==0xff&&m[2]==0xff&&m[3]==0xff&&m[4]==0xff&&m[5]==0xff; }

static bool matches_bssid(const uint8_t *frame)
{
    if (!s_has_bssid) return true;
    const uint8_t *a1 = frame + 4;  // addr1
    const uint8_t *a2 = frame + 10; // addr2
    const uint8_t *a3 = frame + 16; // addr3
    return memcmp(a1,s_bssid,6)==0 || memcmp(a2,s_bssid,6)==0 || memcmp(a3,s_bssid,6)==0 || is_bcast(a1);
}

static void parse_eapol(const uint8_t *p, uint16_t len)
{
    // Very small heuristic: locate LLC/SNAP ethertype 0x888e
    int off = -1;
    // try common offsets for qos/non-qos data
    int candidates[] = {24+8, 26+8, 30+8, 24, 30};
    for (size_t i=0;i<sizeof(candidates)/sizeof(candidates[0]);i++){
        int o=candidates[i];
        if (o+2 < len && p[o]==0x88 && p[o+1]==0x8e) { off=o; break; }
    }
    if (off < 0) return;
    app_state_get()->eapol_count++;
    // PMKID heuristic: in EAPOL-Key msg1, key data may contain RSN PMKID KDE (dd 14 00 0f ac 04 ...)
    for (int i = off; i + 8 < len; i++) {
        if (p[i]==0xdd && p[i+2]==0x00 && p[i+3]==0x0f && p[i+4]==0xac && p[i+5]==0x04) {
            app_state_get()->pmkid_count++;
            ESP_LOGW(TAG, "PMKID candidate seen (count=%u)", (unsigned)app_state_get()->pmkid_count);
            break;
        }
    }
    ESP_LOGI(TAG, "EAPOL frame captured (total=%u)", (unsigned)app_state_get()->eapol_count);
}

static void capture_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!s_run) return;
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const uint8_t *p = pkt->payload;
    uint16_t len = pkt->rx_ctrl.sig_len;
    if (len < 24) return;
    if (!matches_bssid(p)) return;

    uint16_t fc = u16(p);
    uint8_t ftype = (fc >> 2) & 0x3;
    bool is_data = (ftype == 2);
    bool maybe_eapol = false;
    if (is_data) {
        for (int i = 24; i + 2 < (int)len && i < 60; i++) {
            if (p[i] == 0x88 && p[i+1] == 0x8e) { maybe_eapol = true; break; }
        }
    }
    // Save only EAPOL + adjacent mgmt (beacon/probe/auth/assoc) for target to keep pcap useful but small
    uint8_t st = (fc >> 4) & 0xf;
    bool mgmt_keep = (ftype == 0) && (st==8 || st==4 || st==5 || st==0 || st==1 || st==2 || st==3 || st==11);
    if (maybe_eapol || mgmt_keep) {
        if (pcap_is_open()) pcap_write_packet(p, len, pkt->rx_ctrl.rssi);
    }
    if (maybe_eapol) parse_eapol(p, len);
}

static esp_err_t capture_start_internal(const uint8_t bssid[6], uint8_t channel, pcap_sink_t sink, int fd)
{
    if (s_run) capture_stop();
    s_run = false;
    if (bssid) { memcpy(s_bssid, bssid, 6); s_has_bssid = true; memcpy(app_state_get()->target_bssid, bssid, 6); app_state_get()->has_target = true; }
    else { s_has_bssid = false; app_state_get()->has_target = false; }

    if (sink != PCAP_SINK_NONE) {
        esp_err_t perr;
        if (sink == PCAP_SINK_SERIAL) {
            perr = pcap_open_serial();
            if (perr == ESP_OK) strncpy(app_state_get()->pcap_file, "(serial)", sizeof(app_state_get()->pcap_file)-1);
        } else if (sink == PCAP_SINK_SOCKET) {
            perr = pcap_open_socket(fd);
            if (perr == ESP_OK) strncpy(app_state_get()->pcap_file, "(tcp)", sizeof(app_state_get()->pcap_file)-1);
        } else {
            char path[64];
            snprintf(path, sizeof(path), CAPTURE_DIR "/eapol_%u.pcap", (unsigned)esp_log_timestamp());
            perr = pcap_open_file(path);
            if (perr == ESP_OK) strncpy(app_state_get()->pcap_file, path, sizeof(app_state_get()->pcap_file)-1);
        }
        if (perr != ESP_OK) {
            if (sink != PCAP_SINK_SERIAL) app_log("capture: pcap open failed (%s)", esp_err_to_name(perr));
            return perr;
        }
        app_state_get()->pcap_packets = 0;
    } else {
        app_state_get()->pcap_file[0] = 0;
        app_state_get()->pcap_packets = 0;
    }
    app_state_get()->eapol_count = 0;
    app_state_get()->pmkid_count = 0;
    wifi_mgr_set_channel(channel);
    s_run = true;
    app_state_get()->capturing = true;
    app_state_get()->mode = MODE_CAPTURE;
    bool quiet = (sink == PCAP_SINK_SERIAL);
    char bs[18]="-"; if(s_has_bssid) bssid_to_str(s_bssid,bs,sizeof(bs));
    if (!quiet) {
        app_log("capture: started ch=%u target=%s (waiting for EAPOL/handshake)", channel, bs);
        ESP_LOGI(TAG, "capture start ch=%u target=%d", channel, s_has_bssid);
    }
    esp_err_t err = wifi_mgr_start_promisc(capture_cb);
    if (err != ESP_OK) {
        if (!quiet) app_log("capture: promisc start failed: %s", esp_err_to_name(err));
        capture_stop();
        return err;
    }
    return ESP_OK;
}

esp_err_t capture_start(const uint8_t bssid[6], uint8_t channel, bool write_pcap)
{
    return capture_start_internal(bssid, channel, write_pcap ? PCAP_SINK_FILE : PCAP_SINK_NONE, -1);
}

esp_err_t capture_start_serial(const uint8_t bssid[6], uint8_t channel)
{
    return capture_start_internal(bssid, channel, PCAP_SINK_SERIAL, -1);
}

esp_err_t capture_start_socket(int fd, const uint8_t bssid[6], uint8_t channel)
{
    return capture_start_internal(bssid, channel, PCAP_SINK_SOCKET, fd);
}

esp_err_t capture_stop(void)
{
    s_run = false;
    wifi_mgr_stop_promisc();
    bool was_serial = (pcap_sink() == PCAP_SINK_SERIAL);
    uint32_t pkts = app_state_get()->pcap_packets;
    uint32_t eap = app_state_get()->eapol_count;
    uint32_t pmk = app_state_get()->pmkid_count;
    uint32_t drops = pcap_dropped();
    pcap_close();
    app_state_get()->capturing = false;
    if (app_state_get()->mode == MODE_CAPTURE) app_state_get()->mode = MODE_IDLE;
    if (!was_serial) {
        app_log("capture: stopped eapol=%u pmkid=%u pkts=%u drops=%u", (unsigned)eap, (unsigned)pmk, (unsigned)pkts, (unsigned)drops);
        ESP_LOGI(TAG, "capture stopped eapol=%u pmkid=%u drops=%u", (unsigned)eap, (unsigned)pmk, (unsigned)drops);
    }
    return ESP_OK;
}
