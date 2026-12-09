#include <string.h>
#include <stdio.h>
#include "ble_mgr.h"
#include "app_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_timer.h"
#include "esp_log.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_hs_adv.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "host/ble_gap.h"

static const char *TAG = "ble";
static ble_dev_t s_devs[40];
static size_t s_count = 0;
static SemaphoreHandle_t s_lock;
static volatile bool s_scanning = false;
static volatile bool s_inited = false;
static volatile bool s_host_started = false;
static int s_duration_sec = 0;
static int64_t s_scan_start_us = 0;

static void lock(void){ if(!s_lock) s_lock = xSemaphoreCreateMutex(); if(s_lock) xSemaphoreTake(s_lock, portMAX_DELAY); }
static void unlock(void){ if(s_lock) xSemaphoreGive(s_lock); }

static void upsert_dev(const char *addr, const char *name, int8_t rssi, uint8_t addr_type, uint8_t adv_type)
{
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000ULL);
    lock();
    for (size_t i=0;i<s_count;i++) {
        if (strcmp(s_devs[i].addr, addr) == 0) {
            s_devs[i].rssi = rssi;
            s_devs[i].adv_type = adv_type;
            s_devs[i].addr_type = addr_type;
            s_devs[i].seen++;
            s_devs[i].last_seen_ms = now;
            if (name && name[0] && (!s_devs[i].name[0] || strcmp(s_devs[i].name, "(unknown)") == 0)) {
                strncpy(s_devs[i].name, name, sizeof(s_devs[i].name)-1);
                s_devs[i].name[sizeof(s_devs[i].name)-1] = 0;
            }
            unlock();
            return;
        }
    }
    if (s_count < 40) {
        ble_dev_t *d = &s_devs[s_count++];
        memset(d,0,sizeof(*d));
        strncpy(d->addr, addr, sizeof(d->addr)-1);
        strncpy(d->name, (name && name[0]) ? name : "(unknown)", sizeof(d->name)-1);
        d->rssi = rssi;
        d->addr_type = addr_type;
        d->adv_type = adv_type;
        d->seen = 1;
        d->last_seen_ms = now;
    }
    unlock();
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    if (event->type == BLE_GAP_EVENT_DISC) {
        char addr[18];
        snprintf(addr, sizeof(addr), "%02x:%02x:%02x:%02x:%02x:%02x",
                 event->disc.addr.val[5], event->disc.addr.val[4], event->disc.addr.val[3],
                 event->disc.addr.val[2], event->disc.addr.val[1], event->disc.addr.val[0]);
        char name[32] = {0};
        struct ble_hs_adv_fields fields;
        if (ble_hs_adv_parse_fields(&fields, event->disc.data, event->disc.length_data) == 0) {
            if (fields.name != NULL && fields.name_len > 0) {
                size_t n = fields.name_len;
                if (n > sizeof(name)-1) n = sizeof(name)-1;
                memcpy(name, fields.name, n);
                name[n] = 0;
            }
        }
        upsert_dev(addr, name, event->disc.rssi, event->disc.addr.type, event->disc.event_type);
    } else if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        s_scanning = false;
        app_log("ble: scan complete (%u devices)", (unsigned)s_count);
    }
    return 0;
}

static void ble_host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        app_log("ble: addr setup failed rc=%d", rc);
    }
}

static void on_reset(int reason)
{
    app_log("ble: host reset reason=%d", reason);
}

esp_err_t ble_mgr_init(void)
{
    if (s_inited) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    esp_err_t err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init failed: %s", esp_err_to_name(err));
        app_log("ble: init failed: %s", esp_err_to_name(err));
        return err;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_svc_gap_init();
    ble_svc_gap_device_name_set("espghost-plus");
    nimble_port_freertos_init(ble_host_task);
    s_host_started = true;
    s_inited = true;
    app_log("ble: nimble ready");
    ESP_LOGI(TAG, "nimble ready");
    return ESP_OK;
}

esp_err_t ble_scan_start(int duration_sec)
{
    if (!s_inited) {
        esp_err_t err = ble_mgr_init();
        if (err != ESP_OK) return err;
    }
    if (s_scanning) return ESP_OK;
    if (duration_sec < 0) duration_sec = 0;
    if (duration_sec > 60) duration_sec = 60;
    s_duration_sec = duration_sec;

    struct ble_gap_disc_params disc_params;
    memset(&disc_params, 0, sizeof(disc_params));
    disc_params.filter_duplicates = 0;
    disc_params.passive = 1;
    disc_params.itvl = 0x50;
    disc_params.window = 0x30;

    uint8_t own_addr_type;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        app_log("ble: addr type infer failed rc=%d", rc);
        return ESP_FAIL;
    }

    rc = ble_gap_disc(own_addr_type, duration_sec * 1000, &disc_params, gap_event, NULL);
    if (rc != 0) {
        app_log("ble: scan start failed rc=%d", rc);
        return ESP_FAIL;
    }
    s_scanning = true;
    s_scan_start_us = esp_timer_get_time();
    app_log("ble: scan started dur=%ds", duration_sec);
    return ESP_OK;
}

esp_err_t ble_scan_stop(void)
{
    if (!s_scanning) return ESP_OK;
    int rc = ble_gap_disc_cancel();
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        app_log("ble: scan stop failed rc=%d", rc);
        return ESP_FAIL;
    }
    s_scanning = false;
    app_log("ble: scan stopped");
    return ESP_OK;
}

bool ble_scan_is_running(void) { return s_scanning; }

size_t ble_get_results(ble_dev_t *out, size_t max)
{
    lock();
    size_t n = s_count < max ? s_count : max;
    if (out && n > 0) memcpy(out, s_devs, n * sizeof(ble_dev_t));
    unlock();
    return n;
}

void ble_clear_results(void)
{
    lock();
    memset(s_devs, 0, sizeof(s_devs));
    s_count = 0;
    unlock();
}
