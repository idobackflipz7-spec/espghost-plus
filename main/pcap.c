#include <string.h>
#include <stdlib.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
#include "pcap.h"
#include "app_log.h"
#include "storage.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/message_buffer.h"
#include "lwip/sockets.h"

static const char *TAG = "pcap";

/*
 * The promiscuous RX callback must never touch flash/UART/sockets directly:
 * doing so runs inside the WiFi driver task, and as the sink grows (flash GC,
 * deep VFS stack) it stalls the radio and crashes WiFi. Instead the callback
 * only memcpy()s a frame into this message buffer; a dedicated writer task
 * drains it. The callback is therefore cheap and bounded.
 */
#define PCAP_RING_BYTES     (16 * 1024)
#define PCAP_MAX_MSG        (PCAP_SNAPLEN + 64)
#define PCAP_STAGE_BYTES    4096
#define PCAP_MAX_FILE_BYTES (256 * 1024)

typedef struct { uint32_t magic, v_major_v_minor, thiszone, sigfigs, snaplen, linktype; } __attribute__((packed)) pcap_hdr_t;
typedef struct { uint32_t ts_sec, ts_usec, incl_len, orig_len; } __attribute__((packed)) pcap_rec_t;

static SemaphoreHandle_t s_lock;
static SemaphoreHandle_t s_done;
static MessageBufferHandle_t s_mb;
static TaskHandle_t s_task;

static FILE *s_fp;
static int s_sd = -1;                 /* socket fd for PCAP_SINK_SOCKET */
static pcap_sink_t s_sink = PCAP_SINK_NONE;
static esp_log_level_t s_prev_log_level = ESP_LOG_INFO;

static volatile bool s_accept;        /* callback may enqueue */
static volatile bool s_run;           /* writer task stays alive */
static volatile bool s_failed;        /* sink fatal error (stop recording) */
static volatile uint32_t s_dropped;

static size_t s_file_bytes;
static uint8_t s_stage[PCAP_STAGE_BYTES];
static size_t s_stage_len;

/* Only touched from the WiFi RX callback (single producer). */
static uint8_t s_tx_buf[sizeof(pcap_rec_t) + PCAP_SNAPLEN];

static void ensure_lock(void)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    if (!s_done) s_done = xSemaphoreCreateBinary();
}

static void pcap_header(pcap_hdr_t *h)
{
    h->magic = 0xa1b2c3d4;
    h->v_major_v_minor = (2) | (4 << 16);
    h->thiszone = 0;
    h->sigfigs = 0;
    h->snaplen = PCAP_SNAPLEN;
    h->linktype = 105; /* IEEE802_11 */
}

static void write_all_serial(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t w = write(STDOUT_FILENO, p, len);
        if (w <= 0) break;
        p += w;
        len -= (size_t)w;
    }
}

/* Non-blocking: a slow/dead client must never stall capture or WiFi.
 * On backpressure/failure we stop the stream rather than emitting a partial
 * record (which would corrupt the pcap). */
static void sock_write(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        int n = send(s_sd, p, len, 0);
        if (n > 0) { p += n; len -= (size_t)n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            vTaskDelay(pdMS_TO_TICKS(2));
            n = send(s_sd, p, len, 0);
            if (n > 0) { p += n; len -= (size_t)n; continue; }
            s_dropped++;
            s_failed = true;
            s_accept = false;
            return;
        }
        s_failed = true;
        s_accept = false;
        return;
    }
}

static void stage_flush(void)
{
    if (!s_fp || s_stage_len == 0) return;
    size_t w = fwrite(s_stage, 1, s_stage_len, s_fp);
    s_file_bytes += w;
    if (w != s_stage_len) {
        s_failed = true;
        s_accept = false;
    }
    s_stage_len = 0;
    fflush(s_fp);
    if (!s_failed && s_file_bytes >= PCAP_MAX_FILE_BYTES) {
        app_log("pcap: file cap %uKB reached - recording stopped (download/clear, or use TCP streaming)", (unsigned)(PCAP_MAX_FILE_BYTES / 1024));
        s_failed = true;
        s_accept = false;
    }
}

static void sink_write(const void *buf, size_t len)
{
    switch (s_sink) {
    case PCAP_SINK_SERIAL:
        write_all_serial(buf, len);
        break;
    case PCAP_SINK_SOCKET:
        sock_write(buf, len);
        break;
    case PCAP_SINK_FILE:
        if (!s_fp) return;
        {
            const uint8_t *p = (const uint8_t *)buf;
            while (len > 0) {
                if (s_stage_len == PCAP_STAGE_BYTES) {
                    stage_flush();
                    if (!s_fp || s_failed) return;
                }
                size_t space = PCAP_STAGE_BYTES - s_stage_len;
                size_t c = len < space ? len : space;
                memcpy(s_stage + s_stage_len, p, c);
                s_stage_len += c;
                p += c;
                len -= c;
            }
        }
        break;
    default:
        break;
    }
}

static void pcap_writer_task(void *arg)
{
    (void)arg;
    uint8_t *rbuf = malloc(PCAP_MAX_MSG);
    if (!rbuf) {
        s_failed = true;
        s_accept = false;
        s_run = false;
        if (s_done) xSemaphoreGive(s_done);
        s_task = NULL;
        vTaskDelete(NULL);
        return;
    }
    for (;;) {
        if (!s_run && xMessageBufferIsEmpty(s_mb)) break;
        size_t rn = xMessageBufferReceive(s_mb, rbuf, PCAP_MAX_MSG, pdMS_TO_TICKS(50));
        if (rn > 0) {
            sink_write(rbuf, rn);
        } else if (s_sink == PCAP_SINK_FILE) {
            stage_flush();
        }
    }
    if (s_sink == PCAP_SINK_FILE) stage_flush();
    free(rbuf);
    if (s_done) xSemaphoreGive(s_done);
    s_task = NULL;
    vTaskDelete(NULL);
}

static esp_err_t worker_start(void)
{
    if (!s_mb) {
        s_mb = xMessageBufferCreate(PCAP_RING_BYTES);
        if (!s_mb) return ESP_ERR_NO_MEM;
    } else {
        xMessageBufferReset(s_mb);
    }
    /* clear any stale completion signal */
    xSemaphoreTake(s_done, 0);
    s_run = true;
    if (xTaskCreate(pcap_writer_task, "pcap_wr", 6144, NULL, 6, &s_task) != pdPASS) {
        s_task = NULL;
        s_run = false;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

static bool worker_stop(void)
{
    s_accept = false;
    s_run = false;
    if (s_task) {
        if (xSemaphoreTake(s_done, pdMS_TO_TICKS(3000)) != pdTRUE) return false;
    }
    return true;
}

static esp_err_t pcap_begin(pcap_sink_t sink)
{
    s_sink = sink;
    s_accept = false;
    s_failed = false;
    s_dropped = 0;
    s_stage_len = 0;
    s_file_bytes = 0;
    if (worker_start() != ESP_OK) {
        s_sink = PCAP_SINK_NONE;
        return ESP_ERR_NO_MEM;
    }
    s_accept = true;
    return ESP_OK;
}

esp_err_t pcap_open_file(const char *path)
{
    pcap_close();
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);

    size_t total = 0, used = 0;
    storage_info(&total, &used);
    if (total > 0 && (total - used) < 32 * 1024) {
        app_log("pcap: low storage (%u/%u) clearing old pcaps", (unsigned)used, (unsigned)total);
        storage_clear_pcaps();
    }

    s_fp = fopen(path, "wb");
    if (!s_fp) {
        app_log("pcap: open failed %s (used=%u/%u)", path, (unsigned)used, (unsigned)total);
        xSemaphoreGive(s_lock);
        return ESP_FAIL;
    }
    pcap_hdr_t hdr;
    pcap_header(&hdr);
    if (fwrite(&hdr, sizeof(hdr), 1, s_fp) != 1) {
        fclose(s_fp);
        s_fp = NULL;
        xSemaphoreGive(s_lock);
        return ESP_FAIL;
    }
    fflush(s_fp);

    if (pcap_begin(PCAP_SINK_FILE) != ESP_OK) {
        fclose(s_fp);
        s_fp = NULL;
        xSemaphoreGive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreGive(s_lock);
    app_log("pcap: opened file %s", path);
    return ESP_OK;
}

esp_err_t pcap_open(const char *path) { return pcap_open_file(path); }

esp_err_t pcap_open_serial(void)
{
    pcap_close();
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);

    s_prev_log_level = esp_log_level_get("*");
    esp_log_level_set("*", ESP_LOG_NONE);

    pcap_hdr_t hdr;
    pcap_header(&hdr);
    write_all_serial(&hdr, sizeof(hdr));

    if (pcap_begin(PCAP_SINK_SERIAL) != ESP_OK) {
        esp_log_level_set("*", s_prev_log_level);
        xSemaphoreGive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t pcap_open_socket(int fd)
{
    pcap_close();
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);

    s_sd = fd;
    pcap_hdr_t hdr;
    pcap_header(&hdr);

    /* Header is sent reliably (bounded retry) before streaming starts. */
    const uint8_t *p = (const uint8_t *)&hdr;
    size_t rem = sizeof(hdr);
    int tries = 0;
    while (rem > 0) {
        int n = send(s_sd, p, rem, 0);
        if (n > 0) { p += n; rem -= (size_t)n; tries = 0; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++tries > 100) break;
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        break;
    }
    if (rem != 0) {
        s_sd = -1;
        xSemaphoreGive(s_lock);
        return ESP_FAIL;
    }

    if (pcap_begin(PCAP_SINK_SOCKET) != ESP_OK) {
        s_sd = -1;
        xSemaphoreGive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t pcap_write_packet(const uint8_t *buf, uint32_t len, int8_t rssi)
{
    (void)rssi;
    if (!s_accept || !s_mb || s_failed) return ESP_ERR_INVALID_STATE;

    uint32_t incl = len > PCAP_SNAPLEN ? PCAP_SNAPLEN : len;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    pcap_rec_t rec;
    rec.ts_sec = (uint32_t)tv.tv_sec;
    rec.ts_usec = (uint32_t)tv.tv_usec;
    rec.incl_len = incl;
    rec.orig_len = len;

    memcpy(s_tx_buf, &rec, sizeof(rec));
    if (incl) memcpy(s_tx_buf + sizeof(rec), buf, incl);
    size_t total = sizeof(rec) + incl;

    if (xMessageBufferSend(s_mb, s_tx_buf, total, 0) != total) {
        s_dropped++;
        return ESP_ERR_NO_MEM;
    }
    app_state_get()->pcap_packets++;
    return ESP_OK;
}

void pcap_close(void)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);

    s_accept = false;
    bool drained = worker_stop();

    if (s_sink == PCAP_SINK_SERIAL) {
        esp_log_level_set("*", s_prev_log_level);
    }
    if (drained) {
        if (s_fp) {
            stage_flush();
            fflush(s_fp);
            fclose(s_fp);
        }
        s_fp = NULL;
        s_sd = -1;            /* socket owned by caller */
        s_sink = PCAP_SINK_NONE;
        s_failed = false;
        s_stage_len = 0;
        s_file_bytes = 0;
    } else {
        /* Writer is stuck (e.g. blocking serial write). Leave resources to the
         * orphaned task; mark closed logically so a new session can start fresh. */
        ESP_LOGW(TAG, "pcap writer did not drain; detaching");
        s_fp = NULL;
        s_sd = -1;
        s_sink = PCAP_SINK_NONE;
        s_failed = false;
        s_stage_len = 0;
        s_file_bytes = 0;
        s_mb = NULL;
        s_task = NULL;
        s_done = NULL; /* orphan will give a lost semaphore; leak is acceptable */
    }

    xSemaphoreGive(s_lock);
}

bool pcap_is_open(void) { return s_sink != PCAP_SINK_NONE; }
pcap_sink_t pcap_sink(void) { return s_sink; }
uint32_t pcap_dropped(void) { return s_dropped; }
bool pcap_sink_failed(void) { return s_failed; }
