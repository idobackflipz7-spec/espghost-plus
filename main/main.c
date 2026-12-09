#include <string.h>
#include "app_common.h"
#include "wifi_mgr.h"
#include "web_ui.h"
#include "serial_cli.h"
#include "pcap_stream.h"
#include "storage.h"
#include "ble_mgr.h"
#include "app_log.h"
#include "nvs_flash.h"
#include "esp_event.h"
#include "esp_netif.h"

static const char *TAG = "main";
static app_state_t g_state;

app_state_t *app_state_get(void) { return &g_state; }

const char *bssid_to_str(const uint8_t *bssid, char *out, size_t out_len)
{
    snprintf(out, out_len, "%02x:%02x:%02x:%02x:%02x:%02x",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
    return out;
}

bool str_to_bssid(const char *s, uint8_t out[6])
{
    int v[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
    return true;
}

void app_main(void)
{
    memset(&g_state, 0, sizeof(g_state));
    g_state.mode = MODE_IDLE;
    g_state.channel = 1;

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    app_log_init();
        ESP_ERROR_CHECK(storage_init());
    ESP_ERROR_CHECK(wifi_mgr_init());
    ESP_ERROR_CHECK(web_ui_start());
    ESP_ERROR_CHECK(pcap_stream_start());
    if (ble_mgr_init() != ESP_OK) {
        app_log("ble: init failed (wifi features still available)");
    }
    ESP_ERROR_CHECK(serial_cli_start());
    app_log("ready. AP=espghost-plus web=http://192.168.4.1/ stream=tcp:%d", PCAP_TCP_PORT);

    ESP_LOGI(TAG, "%s ready", APP_NAME);
}
