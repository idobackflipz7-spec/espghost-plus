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

typedef enum {
    BLE_SPAM_OFF = 0,
    BLE_SPAM_APPLE,
    BLE_SPAM_SAMSUNG,
    BLE_SPAM_GOOGLE,
    BLE_SPAM_NAMEFLOOD,
    BLE_SPAM_ALL,
} ble_spam_mode_t;

esp_err_t ble_mgr_init(void);
esp_err_t ble_scan_start(int duration_sec);
esp_err_t ble_scan_stop(void);
bool ble_scan_is_running(void);
size_t ble_get_results(ble_dev_t *out, size_t max, const char *name_filter, const char *addr_filter, int rssi_min);
void ble_clear_results(void);

esp_err_t ble_gatt_browse(const char *addr_str, uint8_t addr_type);
esp_err_t ble_gatt_disconnect(void);
bool ble_gatt_is_busy(void);
bool ble_gatt_is_connected(void);
const char *ble_gatt_result(void); /* pointer to internal buffer; copy if needed */
const char *ble_gatt_target(void);

esp_err_t ble_spam_start(int mode, int duration_sec);
esp_err_t ble_spam_stop(void);
bool ble_spam_is_running(void);
int ble_spam_sent(void);
const char *ble_spam_last_error(void);
const char *ble_spam_mode_name(int mode);
