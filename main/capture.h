#pragma once
#include "app_common.h"
esp_err_t capture_start(const uint8_t bssid[6], uint8_t channel, bool write_pcap);
esp_err_t capture_start_smart(const uint8_t bssid[6], uint8_t channel); /* SPIFFS: EAPOL-only */
esp_err_t capture_start_deauth_then_smart(const uint8_t bssid[6], uint8_t channel, int deauth_sec, int capture_sec);
esp_err_t capture_start_serial(const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_start_socket(int fd, const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_stop(void);
