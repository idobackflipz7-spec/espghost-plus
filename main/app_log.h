#pragma once
#include <stddef.h>
void app_log_init(void);
void app_log(const char *fmt, ...);
size_t app_log_read(char *out, size_t out_len);
void app_log_clear(void);
