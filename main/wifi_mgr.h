#pragma once
#include "app_common.h"
#include "esp_wifi.h"
esp_err_t wifi_mgr_init(void);
esp_err_t wifi_mgr_set_channel(uint8_t ch);
esp_err_t wifi_mgr_start_promisc(wifi_promiscuous_cb_t cb);
esp_err_t wifi_mgr_stop_promisc(void);
esp_err_t wifi_mgr_scan(ap_info_t *out, size_t max, size_t *found);
