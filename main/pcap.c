#include <string.h>
#include <sys/time.h>
#include "pcap.h"

static FILE *s_fp = NULL;
static SemaphoreHandle_t s_lock;

typedef struct { uint32_t magic, v_major_v_minor, thiszone, sigfigs, snaplen, linktype; } __attribute__((packed)) pcap_hdr_t;
typedef struct { uint32_t ts_sec, ts_usec, incl_len, orig_len; } __attribute__((packed)) pcap_rec_t;

esp_err_t pcap_open(const char *path)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_fp) { fclose(s_fp); s_fp = NULL; }
    s_fp = fopen(path, "wb");
    if (!s_fp) { xSemaphoreGive(s_lock); return ESP_FAIL; }
    pcap_hdr_t hdr = { .magic = 0xa1b2c3d4, .v_major_v_minor = (2) | (4 << 16), .thiszone = 0, .sigfigs = 0, .snaplen = PCAP_SNAPLEN, .linktype = 105 /* IEEE802_11 */ };
    fwrite(&hdr, sizeof(hdr), 1, s_fp);
    fflush(s_fp);
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t pcap_write_packet(const uint8_t *buf, uint32_t len, int8_t rssi)
{
    (void)rssi;
    if (!s_fp) return ESP_ERR_INVALID_STATE;
    uint32_t incl = len > PCAP_SNAPLEN ? PCAP_SNAPLEN : len;
    struct timeval tv; gettimeofday(&tv, NULL);
    pcap_rec_t rec = { .ts_sec = (uint32_t)tv.tv_sec, .ts_usec = (uint32_t)tv.tv_usec, .incl_len = incl, .orig_len = len };
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwrite(&rec, sizeof(rec), 1, s_fp);
    fwrite(buf, incl, 1, s_fp);
    if ((++app_state_get()->pcap_packets % 20) == 0) fflush(s_fp);
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

void pcap_close(void)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_fp) { fflush(s_fp); fclose(s_fp); s_fp = NULL; }
    xSemaphoreGive(s_lock);
}

bool pcap_is_open(void) { return s_fp != NULL; }
