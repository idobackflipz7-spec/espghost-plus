#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdarg.h>
#include <limits.h>
#include "ble_mgr.h"
#include "app_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "esp_random.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_hs_adv.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "host/ble_gap.h"
#include "host/ble_uuid.h"
#include "host/ble_hs_id.h"
#include "host/ble_gatt.h"

static const char *TAG = "ble";
#define BLE_MAX_DEVS 60
static ble_dev_t s_devs[BLE_MAX_DEVS];
static size_t s_count = 0;
static SemaphoreHandle_t s_lock;
static volatile bool s_scanning = false;
static volatile bool s_inited = false;
static volatile bool s_host_synced = false;

static void lock(void){ if(!s_lock) s_lock = xSemaphoreCreateMutex(); if(s_lock) xSemaphoreTake(s_lock, portMAX_DELAY); }
static void unlock(void){ if(s_lock) xSemaphoreGive(s_lock); }

static bool stristr_contains(const char *hay, const char *needle){
    if (!needle || !needle[0]) return true;
    if (!hay) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i=0; while (i<nlen && p[i] && tolower((unsigned char)p[i])==tolower((unsigned char)needle[i])) i++;
        if (i==nlen) return true;
    }
    return false;
}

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
    if (s_count < BLE_MAX_DEVS) {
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

/* ---------- GATT browse ---------- */
static char s_gatt[4096];
static volatile bool s_gatt_busy = false;
static volatile bool s_gatt_connected = false;
static uint16_t s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
static char s_gatt_target[18] = "-";
static SemaphoreHandle_t s_gatt_done;
static TaskHandle_t s_gatt_task;

static void gatt_append(const char *fmt, ...)
{
    va_list ap;
    size_t len = strlen(s_gatt);
    if (len >= sizeof(s_gatt)-2) return;
    va_start(ap, fmt);
    vsnprintf(s_gatt + len, sizeof(s_gatt) - len, fmt, ap);
    va_end(ap);
}

static void uuid_to_str(const ble_uuid_t *uuid, char *buf, size_t len)
{
    if (!uuid) { snprintf(buf,len,"?"); return; }
    if (uuid->type == BLE_UUID_TYPE_16) {
        snprintf(buf,len,"0x%04x", ((const ble_uuid16_t*)uuid)->value);
    } else if (uuid->type == BLE_UUID_TYPE_32) {
        snprintf(buf,len,"0x%08lx", (unsigned long)((const ble_uuid32_t*)uuid)->value);
    } else {
        const ble_uuid128_t *u = (const ble_uuid128_t*)uuid;
        /* print reversed (standard) */
        snprintf(buf,len,"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            u->value[15],u->value[14],u->value[13],u->value[12],u->value[11],u->value[10],u->value[9],u->value[8],
            u->value[7],u->value[6],u->value[5],u->value[4],u->value[3],u->value[2],u->value[1],u->value[0]);
    }
}

static int gatt_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg)
{
    (void)conn_handle; (void)arg;
    if (error->status == 0 && chr) {
        char u[48]; uuid_to_str(&chr->uuid.u, u, sizeof(u));
        gatt_append("  chr handle=%u uuid=%s props=0x%02x\n", chr->val_handle, u, chr->properties);
        return 0;
    }
    if (error->status == BLE_HS_EDONE) { xSemaphoreGive(s_gatt_done); return 0; }
    gatt_append("  chr discovery err status=%d\n", error->status);
    xSemaphoreGive(s_gatt_done);
    return 0;
}

static int gatt_svc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_svc *svc, void *arg)
{
    (void)arg;
    if (error->status == 0 && svc) {
        char u[48]; uuid_to_str(&svc->uuid.u, u, sizeof(u));
        gatt_append("svc %u-%u uuid=%s\n", svc->start_handle, svc->end_handle, u);
        int rc = ble_gattc_disc_all_chrs(conn_handle, svc->start_handle, svc->end_handle, gatt_chr_cb, NULL);
        if (rc != 0) { gatt_append("  (chr discover start failed rc=%d)\n", rc); }
        else {
            /* wait for this service's chr discovery to finish */
            xSemaphoreTake(s_gatt_done, pdMS_TO_TICKS(3000));
        }
        return 0;
    }
    if (error->status == BLE_HS_EDONE) { xSemaphoreGive(s_gatt_done); return 0; }
    gatt_append("svc discovery err status=%d\n", error->status);
    xSemaphoreGive(s_gatt_done);
    return 0;
}

static int gatt_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    if (event->type == BLE_GAP_EVENT_CONNECT) {
        if (event->connect.status == 0) {
            s_gatt_conn = event->connect.conn_handle;
            s_gatt_connected = true;
            gatt_append("connected (handle=%u)\n", s_gatt_conn);
        } else {
            gatt_append("connect failed status=%d\n", event->connect.status);
            s_gatt_connected = false;
            s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
        }
        xSemaphoreGive(s_gatt_done);
        return 0;
    } else if (event->type == BLE_GAP_EVENT_DISCONNECT) {
        gatt_append("disconnected reason=%d\n", event->disconnect.reason);
        s_gatt_connected = false;
        s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
        xSemaphoreGive(s_gatt_done);
        return 0;
    }
    return 0;
}

typedef struct { ble_addr_t addr; char addr_str[18]; } gatt_req_t;

static void gatt_task(void *arg)
{
    gatt_req_t *req = (gatt_req_t*)arg;
    s_gatt_busy = true;
    memset(s_gatt, 0, sizeof(s_gatt));
    strncpy(s_gatt_target, req->addr_str, sizeof(s_gatt_target)-1);
    gatt_append("GATT browse %s\n", req->addr_str);

    if (s_scanning) ble_scan_stop();

    uint8_t own_addr_type = BLE_OWN_ADDR_PUBLIC;
    ble_hs_id_infer_auto(0, &own_addr_type);
    int rc = ble_gap_connect(own_addr_type, &req->addr, 10000, NULL, gatt_gap_event, NULL);
    if (rc != 0) {
        gatt_append("connect start failed rc=%d\n", rc);
        app_log("ble: gatt connect start failed rc=%d", rc);
        goto out;
    }
    /* wait for connect */
    if (xSemaphoreTake(s_gatt_done, pdMS_TO_TICKS(12000)) != pdTRUE || !s_gatt_connected) {
        if (s_gatt_conn == BLE_HS_CONN_HANDLE_NONE && !s_gatt_connected) {
            gatt_append("connect timeout\n");
        }
        goto out;
    }

    gatt_append("discovering services...\n");
    rc = ble_gattc_disc_all_svcs(s_gatt_conn, gatt_svc_cb, NULL);
    if (rc != 0) {
        gatt_append("svc discover start failed rc=%d\n", rc);
    } else {
        /* wait for full service discovery done */
        xSemaphoreTake(s_gatt_done, pdMS_TO_TICKS(15000));
    }

    gatt_append("browse complete\n");
    /* disconnect */
    if (s_gatt_connected && s_gatt_conn != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(s_gatt_conn, BLE_ERR_REM_USER_CONN_TERM);
        xSemaphoreTake(s_gatt_done, pdMS_TO_TICKS(3000));
    }
out:
    s_gatt_busy = false;
    s_gatt_task = NULL;
    free(req);
    vTaskDelete(NULL);
}

static bool parse_addr(const char *s, ble_addr_t *out)
{
    unsigned int b[6];
    if (!s) return false;
    if (sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &b[5],&b[4],&b[3],&b[2],&b[1],&b[0]) != 6) return false;
    for(int i=0;i<6;i++) out->val[i] = (uint8_t)b[i];
    return true;
}

esp_err_t ble_gatt_browse(const char *addr_str, uint8_t addr_type)
{
    if (!s_inited) { esp_err_t e = ble_mgr_init(); if (e!=ESP_OK) return e; }
    if (s_gatt_busy) return ESP_ERR_INVALID_STATE;
    if (!s_gatt_done) s_gatt_done = xSemaphoreCreateBinary();
    ble_addr_t addr = {0};
    if (!parse_addr(addr_str, &addr)) return ESP_ERR_INVALID_ARG;
    addr.type = addr_type;
    gatt_req_t *req = calloc(1,sizeof(*req));
    if (!req) return ESP_ERR_NO_MEM;
    req->addr = addr;
    strncpy(req->addr_str, addr_str, sizeof(req->addr_str)-1);
    if (xTaskCreate(gatt_task, "ble_gatt", 6144, req, 5, &s_gatt_task) != pdPASS) { free(req); return ESP_FAIL; }
    return ESP_OK;
}

esp_err_t ble_gatt_disconnect(void)
{
    if (s_gatt_connected && s_gatt_conn != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(s_gatt_conn, BLE_ERR_REM_USER_CONN_TERM);
    }
    return ESP_OK;
}
bool ble_gatt_is_busy(void){ return s_gatt_busy; }
bool ble_gatt_is_connected(void){ return s_gatt_connected; }
const char *ble_gatt_result(void){ return s_gatt; }
const char *ble_gatt_target(void){ return s_gatt_target; }

/* ---------- BLE spam (advertisement bursts) ---------- */
static volatile bool s_spam_running = false;
static volatile int s_spam_mode = BLE_SPAM_OFF;
static volatile int s_spam_sent = 0;
static TaskHandle_t s_spam_task;
static int s_spam_duration = 10;

static void make_random_addr(uint8_t addr[6]){
    uint32_t r1 = esp_random(); uint32_t r2 = esp_random();
    memcpy(addr,&r1,4); memcpy(addr+4,&r2,2);
    addr[5] |= 0xC0; /* random static address: top two bits 11 */
}

static int s_spam_last_rc = 0;
static char s_spam_last_err[64] = "";

static void spam_adv_once(const uint8_t *payload, size_t len, const char *name)
{
    (void)name;
    struct ble_gap_adv_params advp;
    memset(&advp,0,sizeof(advp));
    advp.conn_mode = BLE_GAP_CONN_MODE_NON;
    advp.disc_mode = BLE_GAP_DISC_MODE_GEN;
    advp.itvl_min = 0x00A0; /* 100ms */
    advp.itvl_max = 0x00F0; /* 150ms */

    ble_gap_adv_stop();
    int rc = ble_gap_adv_set_data(payload, (int)len);
    if (rc != 0) {
        s_spam_last_rc = rc;
        snprintf(s_spam_last_err, sizeof(s_spam_last_err), "set_data rc=%d len=%d", rc, (int)len);
        app_log("ble: spam %s", s_spam_last_err);
        return;
    }
    /* duration_ms: 0 = forever; we use short bursts and rotate payload/address */
    rc = ble_gap_adv_start(BLE_OWN_ADDR_RANDOM, NULL, 1000, &advp, NULL, NULL);
    if (rc == 0) {
        s_spam_sent++;
        s_spam_last_rc = 0;
        if ((s_spam_sent % 10) == 1) snprintf(s_spam_last_err, sizeof(s_spam_last_err), "ok sent=%d", s_spam_sent);
    } else {
        s_spam_last_rc = rc;
        snprintf(s_spam_last_err, sizeof(s_spam_last_err), "adv_start rc=%d", rc);
        app_log("ble: spam %s", s_spam_last_err);
    }
}

static size_t build_name_adv(uint8_t *out, size_t max, const char *name)
{
    (void)max;
    size_t n = strlen(name); if (n>20) n=20;
    size_t pos=0;
    out[pos++]=2; out[pos++]=0x01; out[pos++]=0x06; /* flags LE General Discoverable */
    out[pos++]= (uint8_t)(n+1); out[pos++]=0x09; /* complete local name */
    memcpy(out+pos,name,n); pos+=n;
    return pos;
}

static size_t build_apple_adv(uint8_t *out)
{
    /* Apple manufacturer-style test frame (valid AD structure) */
    size_t i=0;
    out[i++]=0x02; out[i++]=0x01; out[i++]=0x1A; /* flags */
    uint8_t mfg[24]; size_t m=0;
    mfg[m++]=0x4C; mfg[m++]=0x00; /* Apple company ID */
    static const uint8_t types[] = {0x07,0x02,0x0F,0x13,0x14};
    uint8_t t = types[esp_random() % (sizeof(types)/sizeof(types[0]))];
    mfg[m++]=0x07; mfg[m++]=0x19; mfg[m++]=0x07; mfg[m++]=t; mfg[m++]=0x20; mfg[m++]=0x75;
    while(m < 20) mfg[m++] = (uint8_t)esp_random();
    out[i++] = (uint8_t)(m + 1); /* AD len = type + mfg bytes */
    out[i++] = 0xFF; /* manufacturer specific */
    memcpy(out+i, mfg, m); i += m;
    return i;
}

static size_t build_ms_adv(uint8_t *out)
{
    /* Microsoft Swift Pair style (valid AD structure) */
    size_t i=0;
    out[i++]=0x02; out[i++]=0x01; out[i++]=0x06; /* flags */
    uint8_t mfg[] = {0x06, 0x00, 0x03, 0x00, 0x80};
    out[i++] = (uint8_t)(1 + sizeof(mfg));
    out[i++] = 0xFF;
    memcpy(out+i, mfg, sizeof(mfg)); i += sizeof(mfg);
    /* add a name for visibility */
    const char *name = "Phone";
    size_t n = strlen(name);
    out[i++] = (uint8_t)(n+1); out[i++] = 0x09;
    memcpy(out+i,name,n); i+=n;
    return i;
}

static size_t build_samsung_adv(uint8_t *out)
{
    /* Samsung manufacturer-style test frame (valid AD structure) */
    size_t i=0;
    out[i++]=0x02; out[i++]=0x01; out[i++]=0x06; /* flags */
    uint8_t mfg[20]; size_t m=0;
    mfg[m++]=0x75; mfg[m++]=0x00; /* Samsung company ID */
    mfg[m++]=0x42; mfg[m++]=0x04; mfg[m++]=0x01; mfg[m++]=0x80;
    while(m < 16) mfg[m++] = (uint8_t)esp_random();
    out[i++] = (uint8_t)(m + 1);
    out[i++] = 0xFF;
    memcpy(out+i, mfg, m); i += m;
    return i;
}

static void spam_task(void *arg)
{
    (void)arg;
    int64_t end_us = (s_spam_duration <= 0) ? INT64_MAX : (esp_timer_get_time() + (int64_t)s_spam_duration * 1000000LL);
    static const char *names[] = {"AirPods","JBL Flip","Sony WH","Bose QC","Pixel Buds","Galaxy Buds","FreeBuds","ESP32","TV","Speaker","Headphones"};
    if (s_scanning) {
        app_log("ble: stopping scan for spam");
        ble_scan_stop();
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    /* ensure we have a usable random address for advertising */
    uint8_t rnd[6]; make_random_addr(rnd);
    int rc = ble_hs_id_set_rnd(rnd);
    if (rc != 0) { app_log("ble: spam initial set_rnd rc=%d", rc); snprintf(s_spam_last_err,sizeof(s_spam_last_err),"set_rnd rc=%d",rc); s_spam_last_rc=rc; }

    while (s_spam_running && esp_timer_get_time() < end_us) {
        uint8_t buf[31]; size_t len=0;
        int mode = s_spam_mode;
        if (mode == BLE_SPAM_ALL) mode = 1 + (esp_random() % 4);
        const char *nm = names[esp_random() % (sizeof(names)/sizeof(names[0]))];
        switch(mode) {
            case BLE_SPAM_APPLE: len = build_apple_adv(buf); break;
            case BLE_SPAM_SAMSUNG: len = build_samsung_adv(buf); break;
            case BLE_SPAM_GOOGLE: len = build_ms_adv(buf); break;
            case BLE_SPAM_NAMEFLOOD: default: len = build_name_adv(buf,sizeof(buf),nm); break;
        }
        if (len > 31) len = 31;
        /* rotate random address occasionally so devices appear as distinct */
        if ((s_spam_sent % 10) == 0) {
            make_random_addr(rnd);
            ble_gap_adv_stop();
            rc = ble_hs_id_set_rnd(rnd);
            if (rc != 0) { s_spam_last_rc = rc; snprintf(s_spam_last_err,sizeof(s_spam_last_err),"set_rnd rc=%d",rc); app_log("ble: spam %s", s_spam_last_err); }
        }
        spam_adv_once(buf,len,nm);
        /* let the burst air */
        vTaskDelay(pdMS_TO_TICKS(1100));
    }
    ble_gap_adv_stop();
    s_spam_running = false;
    app_log("ble: spam stopped sent=%d", s_spam_sent);
    s_spam_task = NULL;
    vTaskDelete(NULL);
}

static bool ble_wait_synced(int timeout_ms)
{
    int waited = 0;
    while (!s_host_synced && waited < timeout_ms) {
        vTaskDelay(pdMS_TO_TICKS(50));
        waited += 50;
    }
    return s_host_synced;
}

esp_err_t ble_spam_start(int mode, int duration_sec)
{
    if (!s_inited) { esp_err_t e = ble_mgr_init(); if (e!=ESP_OK) return e; }
    if (!ble_wait_synced(3000)) { app_log("ble: spam start blocked (host not synced)"); return ESP_ERR_INVALID_STATE; }
    if (s_spam_running) return ESP_OK;
    if (mode <= BLE_SPAM_OFF || mode > BLE_SPAM_ALL) mode = BLE_SPAM_NAMEFLOOD;
    if (duration_sec < 0) duration_sec = 0;
    if (duration_sec > 300) duration_sec = 300;
    s_spam_mode = mode;
    s_spam_duration = duration_sec;
    s_spam_sent = 0;
    s_spam_last_rc = 0;
    s_spam_last_err[0] = 0;
    s_spam_running = true;
    if (xTaskCreate(spam_task, "ble_spam", 4096, NULL, 5, &s_spam_task) != pdPASS) { s_spam_running=false; return ESP_FAIL; }
    app_log("ble: spam start mode=%d dur=%d", mode, duration_sec);
    return ESP_OK;
}

esp_err_t ble_spam_stop(void)
{
    s_spam_running = false;
    ble_gap_adv_stop();
    return ESP_OK;
}
bool ble_spam_is_running(void){ return s_spam_running; }
int ble_spam_sent(void){ return s_spam_sent; }
const char *ble_spam_last_error(void){ return s_spam_last_err; }
const char *ble_spam_mode_name(int mode){
    switch(mode){case BLE_SPAM_APPLE:return "apple";case BLE_SPAM_SAMSUNG:return "samsung";case BLE_SPAM_GOOGLE:return "google/swiftpair";case BLE_SPAM_NAMEFLOOD:return "nameflood";case BLE_SPAM_ALL:return "all";default:return "off";}
}

/* ---------- scan / init ---------- */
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
    s_host_synced = true;
    app_log("ble: host synced");
}

static void on_reset(int reason)
{
    app_log("ble: host reset reason=%d", reason);
    s_host_synced = false;
}

static bool ble_wait_synced(int timeout_ms)
{
    int waited = 0;
    while (!s_host_synced && waited < timeout_ms) {
        vTaskDelay(pdMS_TO_TICKS(50));
        waited += 50;
    }
    return s_host_synced;
}

esp_err_t ble_mgr_init(void)
{
    if (s_inited) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    if (!s_gatt_done) s_gatt_done = xSemaphoreCreateBinary();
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
    s_inited = true;
    app_log("ble: nimble ready");
    ESP_LOGI(TAG, "nimble ready");
    return ESP_OK;
}

esp_err_t ble_scan_start(int duration_sec)
{
    if (!s_inited) { esp_err_t err = ble_mgr_init(); if (err != ESP_OK) return err; }
    if (s_scanning) return ESP_OK;
    if (duration_sec < 0) duration_sec = 0;
    if (duration_sec > 60) duration_sec = 60;

    struct ble_gap_disc_params disc_params;
    memset(&disc_params, 0, sizeof(disc_params));
    disc_params.filter_duplicates = 0;
    disc_params.passive = 1;
    disc_params.itvl = 0x50;
    disc_params.window = 0x30;

    uint8_t own_addr_type;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) { app_log("ble: addr type infer failed rc=%d", rc); return ESP_FAIL; }

    rc = ble_gap_disc(own_addr_type, duration_sec * 1000, &disc_params, gap_event, NULL);
    if (rc != 0) { app_log("ble: scan start failed rc=%d", rc); return ESP_FAIL; }
    s_scanning = true;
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

size_t ble_get_results(ble_dev_t *out, size_t max, const char *name_filter, const char *addr_filter, int rssi_min)
{
    lock();
    size_t n = 0;
    for (size_t i=0; i<s_count && n<max; i++) {
        ble_dev_t *d = &s_devs[i];
        if (rssi_min > -127 && d->rssi < rssi_min) continue;
        if (addr_filter && addr_filter[0] && !stristr_contains(d->addr, addr_filter)) continue;
        if (name_filter && name_filter[0] && !stristr_contains(d->name, name_filter)) continue;
        if (out) out[n] = *d;
        n++;
    }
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
