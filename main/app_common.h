#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#define APP_NAME "espghost-plus"
#define APP_VERSION "v0.10.0"
#define MAX_AP_RESULTS 64
#define PCAP_SNAPLEN 512
#define CAPTURE_DIR "/spiffs"

typedef enum {
    MODE_IDLE = 0,
    MODE_RECON,
    MODE_SNIFFER,
    MODE_CAPTURE,
    MODE_ACTIVE,
} app_mode_t;

typedef struct {
    uint8_t bssid[6];
    uint8_t channel;
    char ssid[33];
    int8_t rssi;
    uint8_t auth;
    uint16_t seen;
} ap_info_t;

typedef struct {
    volatile bool scanning;
    volatile bool sniffing;
    volatile bool capturing;
    volatile bool active;
    app_mode_t mode;
    uint8_t channel;
    uint8_t target_bssid[6];
    bool has_target;
    char pcap_file[64];
    uint32_t pcap_packets;
    uint32_t eapol_count;
    uint32_t pmkid_count;
} app_state_t;

app_state_t *app_state_get(void);
const char *bssid_to_str(const uint8_t *bssid, char *out, size_t out_len);
bool str_to_bssid(const char *s, uint8_t out[6]);
