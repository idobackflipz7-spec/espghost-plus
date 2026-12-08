#include <string.h>
#include "wifi_mgr.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"

static const char *TAG = "wifi_mgr";
static bool s_promisc = false;

esp_err_t wifi_mgr_init(void)
{
    // AP netif for web control (also enables http server IP)
    esp_netif_create_default_wifi_ap();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));

    wifi_config_t apcfg = {0};
    strcpy((char*)apcfg.ap.ssid, "espghost-plus");
    apcfg.ap.ssid_len = strlen("espghost-plus");
    apcfg.ap.channel = 1;
    apcfg.ap.max_connection = 2;
    apcfg.ap.authmode = WIFI_AUTH_OPEN; // local-only control AP
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &apcfg));

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_LOGI(TAG, "wifi init (APSTA). AP ssid=espghost-plus ip=192.168.4.1");
    return ESP_OK;
}

esp_err_t wifi_mgr_set_channel(uint8_t ch)
{
    if (ch < 1 || ch > 14) return ESP_ERR_INVALID_ARG;
    app_state_get()->channel = ch;
    // set channel on STA interface (used by promisc/sniffer)
    esp_err_t err = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "set_channel %u failed: %s", ch, esp_err_to_name(err));
    } else {
        ESP_LOGI(TAG, "channel set to %u (APSTA may disconnect web clients if AP channel changes)", ch);
    }
    return err;
}

esp_err_t wifi_mgr_start_promisc(wifi_promiscuous_cb_t cb)
{
    if (s_promisc) wifi_mgr_stop_promisc();
    wifi_promiscuous_filter_t filter = {0};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL;
    esp_err_t err = esp_wifi_set_promiscuous_filter(&filter);
    if (err != ESP_OK) { ESP_LOGE(TAG, "set_promiscuous_filter: %s", esp_err_to_name(err)); return err; }
    err = esp_wifi_set_promiscuous_rx_cb(cb);
    if (err != ESP_OK) { ESP_LOGE(TAG, "set_promiscuous_rx_cb: %s", esp_err_to_name(err)); return err; }
    err = esp_wifi_set_promiscuous(true);
    if (err != ESP_OK) { ESP_LOGE(TAG, "set_promiscuous: %s", esp_err_to_name(err)); return err; }
    s_promisc = true;
    return ESP_OK;
}

esp_err_t wifi_mgr_stop_promisc(void)
{
    if (!s_promisc) return ESP_OK;
    esp_wifi_set_promiscuous(false);
    s_promisc = false;
    return ESP_OK;
}

esp_err_t wifi_mgr_scan(ap_info_t *out, size_t max, size_t *found)
{
    wifi_scan_config_t scan = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 100,
        .scan_time.active.max = 300,
    };
    esp_err_t err = esp_wifi_scan_start(&scan, true);
    if (err != ESP_OK) return err;
    uint16_t ap_num = 0;
    esp_wifi_scan_get_ap_num(&ap_num);
    if (ap_num > max) ap_num = max;
    wifi_ap_record_t *recs = calloc(ap_num, sizeof(wifi_ap_record_t));
    if (!recs) return ESP_ERR_NO_MEM;
    err = esp_wifi_scan_get_ap_records(&ap_num, recs);
    if (err == ESP_OK) {
        for (uint16_t i = 0; i < ap_num; i++) {
            memcpy(out[i].bssid, recs[i].bssid, 6);
            out[i].channel = recs[i].primary;
            strncpy(out[i].ssid, (const char *)recs[i].ssid, 32);
            out[i].ssid[32] = 0;
            out[i].rssi = recs[i].rssi;
            out[i].auth = recs[i].authmode;
            out[i].seen = 1;
        }
        *found = ap_num;
    }
    free(recs);
    return err;
}
