#pragma once
#include "app_common.h"
typedef enum { ACT_DEAUTH = 1, ACT_DISASSOC = 2, ACT_BEACON_SPAM = 3, ACT_PROBE_SPAM = 4 } active_mode_t;
typedef struct {
    active_mode_t mode;
    uint8_t bssid[6];
    bool has_bssid;
    uint8_t channel;
    int duration_sec;
    char ssid[33];      /* optional custom SSID for beacon/probe */
    bool random_ssid;   /* generate random SSIDs */
} active_cfg_t;
esp_err_t active_start_cfg(const active_cfg_t *cfg);
esp_err_t active_start(active_mode_t mode, const uint8_t bssid[6], uint8_t channel, int duration_sec);
esp_err_t active_stop(void);
