#pragma once
#include "app_common.h"

typedef enum {
    CAP_STIM_NONE = 0,
    CAP_STIM_DEAUTH = 1,
    CAP_STIM_DISASSOC = 2,
    CAP_STIM_BEACON = 3,
    CAP_STIM_PROBE = 4,
} cap_stim_mode_t;

esp_err_t capture_start(const uint8_t bssid[6], uint8_t channel, bool write_pcap);
esp_err_t capture_start_smart(const uint8_t bssid[6], uint8_t channel); /* SPIFFS: EAPOL-only */
esp_err_t capture_start_deauth_then_smart(const uint8_t bssid[6], uint8_t channel, int deauth_sec, int capture_sec);
esp_err_t capture_start_stimulus_then_smart(cap_stim_mode_t mode, const uint8_t bssid[6], uint8_t channel,
                                            const char *ssid, int stim_sec, int capture_sec);
esp_err_t capture_start_serial(const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_start_socket(int fd, const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_stop(void);
bool capture_handshake_complete(void);
