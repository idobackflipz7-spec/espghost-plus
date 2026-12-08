#pragma once
#include "app_common.h"
esp_err_t serial_stream_capture(const uint8_t bssid[6], uint8_t channel, int max_packets, int max_seconds);
