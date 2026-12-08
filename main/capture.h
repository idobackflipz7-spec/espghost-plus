#pragma once
#include "app_common.h"
esp_err_t capture_start(const uint8_t bssid[6], uint8_t channel, bool write_pcap);
esp_err_t capture_start_serial(const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_start_socket(int fd, const uint8_t bssid[6], uint8_t channel);
esp_err_t capture_stop(void);
