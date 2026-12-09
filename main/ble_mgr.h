#pragma once
#include "app_common.h"

typedef struct {
    char addr[18];
    char name[32];
    int8_t rssi;
    uint8_t addr_type;
    uint8_t adv_type;
    uint32_t seen;
    uint32_t last_seen_ms;
} ble_dev_t;

esp_err_t ble_mgr_init(void);
esp_err_t ble_scan_start(int duration_sec);
esp_err_t ble_scan_stop(void);
bool ble_scan_is_running(void);
size_t ble_get_results(ble_dev_t *out, size_t max);
void ble_clear_results(void);
