#pragma once
#include "app_common.h"
esp_err_t recon_start(uint8_t channel); // 0 = hop
esp_err_t recon_scan_once(void);         // single all-channel scan
esp_err_t recon_stop(void);
void recon_clear(void);
size_t recon_get_results(ap_info_t *out, size_t max);
