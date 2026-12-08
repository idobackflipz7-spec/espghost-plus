#include <string.h>
#include "recon.h"
#include "wifi_mgr.h"
#include "esp_wifi.h"
#include "esp_timer.h"

static const char *TAG = "recon";
static ap_info_t s_results[MAX_AP_RESULTS];
static size_t s_count = 0;
static TaskHandle_t s_task;
static volatile bool s_run = false;
static uint8_t s_fixed_ch = 0;
static SemaphoreHandle_t s_lock;

static void upsert_ap(const wifi_ap_record_t *r)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; i < s_count; i++) {
        if (memcmp(s_results[i].bssid, r->bssid, 6) == 0) {
            s_results[i].rssi = r->rssi;
            s_results[i].channel = r->primary;
            s_results[i].seen++;
            xSemaphoreGive(s_lock);
            return;
        }
    }
    if (s_count < MAX_AP_RESULTS) {
        ap_info_t *a = &s_results[s_count++];
        memcpy(a->bssid, r->bssid, 6);
        a->channel = r->primary;
        strncpy(a->ssid, (const char *)r->ssid, 32);
        a->ssid[32] = 0;
        a->rssi = r->rssi;
        a->auth = r->authmode;
        a->seen = 1;
    }
    xSemaphoreGive(s_lock);
}

static void recon_task(void *arg)
{
    uint8_t ch = 1;
    while (s_run) {
        uint8_t scan_ch = s_fixed_ch ? s_fixed_ch : ch;
        wifi_scan_config_t scan = {
            .channel = scan_ch,
            .show_hidden = true,
            .scan_type = WIFI_SCAN_TYPE_ACTIVE,
            .scan_time.active.min = 80,
            .scan_time.active.max = 150,
        };
        if (esp_wifi_scan_start(&scan, true) == ESP_OK) {
            uint16_t n = 0;
            esp_wifi_scan_get_ap_num(&n);
            if (n > 16) n = 16;
            wifi_ap_record_t *recs = calloc(n ? n : 1, sizeof(wifi_ap_record_t));
            if (recs && esp_wifi_scan_get_ap_records(&n, recs) == ESP_OK) {
                for (uint16_t i = 0; i < n; i++) upsert_ap(&recs[i]);
                ESP_LOGI(TAG, "ch=%u found=%u total=%u", scan_ch, n, (unsigned)s_count);
            }
            free(recs);
        }
        if (!s_fixed_ch) { ch++; if (ch > 13) ch = 1; }
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    app_state_get()->scanning = false;
    vTaskDelete(NULL);
}

esp_err_t recon_start(uint8_t channel)
{
    if (s_run) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    s_fixed_ch = channel;
    s_run = true;
    app_state_get()->scanning = true;
    app_state_get()->mode = MODE_RECON;
    return xTaskCreate(recon_task, "recon", 4096, NULL, 5, &s_task) == pdPASS ? ESP_OK : ESP_FAIL;
}

esp_err_t recon_stop(void)
{
    s_run = false;
    return ESP_OK;
}

size_t recon_get_results(ap_info_t *out, size_t max)
{
    if (!s_lock) return 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t n = s_count < max ? s_count : max;
    memcpy(out, s_results, n * sizeof(ap_info_t));
    xSemaphoreGive(s_lock);
    return n;
}
