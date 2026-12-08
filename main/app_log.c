#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include "app_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"

#define LOGBUF_SIZE 4096
static char s_buf[LOGBUF_SIZE];
static size_t s_head = 0; // next write
static size_t s_len = 0;
static SemaphoreHandle_t s_lock;
static const char *TAG = "app";

void app_log_init(void)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
}

static void push_char(char c)
{
    size_t idx = (s_head) % LOGBUF_SIZE;
    s_buf[idx] = c;
    s_head = (s_head + 1) % LOGBUF_SIZE;
    if (s_len < LOGBUF_SIZE) s_len++; else { /* overwrite oldest: head already moved */ }
}

void app_log(const char *fmt, ...)
{
    if (!s_lock) app_log_init();
    char line[256];
    unsigned ms = (unsigned)(esp_timer_get_time() / 1000ULL);
    int n = snprintf(line, sizeof(line), "[%u] ", ms);
    if (n < 0) n = 0;
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(line + n, sizeof(line) - n, fmt, ap);
    va_end(ap);
    if (m < 0) m = 0;
    int total = n + m;
    if (total > (int)sizeof(line)-2) total = (int)sizeof(line)-2;
    line[total++] = '\n';
    line[total] = 0;
    ESP_LOGI(TAG, "%s", line); // also serial

    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < total; i++) push_char(line[i]);
    xSemaphoreGive(s_lock);
}

size_t app_log_read(char *out, size_t out_len)
{
    if (!s_lock) app_log_init();
    if (out_len == 0) return 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t len = s_len;
    if (len > out_len - 1) len = out_len - 1;
    size_t start = (s_head + LOGBUF_SIZE - s_len) % LOGBUF_SIZE;
    // if we truncated, move start forward
    size_t skip = s_len - len;
    start = (start + skip) % LOGBUF_SIZE;
    for (size_t i = 0; i < len; i++) out[i] = s_buf[(start + i) % LOGBUF_SIZE];
    out[len] = 0;
    xSemaphoreGive(s_lock);
    return len;
}

void app_log_clear(void)
{
    if (!s_lock) app_log_init();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_head = 0; s_len = 0;
    xSemaphoreGive(s_lock);
}
